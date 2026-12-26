"""Named and anonymous pipes, shared by both emulators.

Some loaders write their payload into a pipe in one thread and read it back in another, so that no copy
from data to code shows up. A host class provides what unpack_waits needs, _bytes and win32.
"""

PREFIX = "\\\\.\\pipe\\"
MAX_WAITING = 32 * 1024 * 1024  # Bytes that nobody has read yet.
MAX_PENDING_READS = 128
FILE_NOT_FOUND, BROKEN_PIPE, INVALID_NAME, PIPE_BUSY, NO_DATA = 2, 109, 123, 231, 232
PIPE_CONNECTED, IO_INCOMPLETE, IO_PENDING = 535, 996, 997
STATUS_PENDING, STATUS_CANCELLED, STATUS_PIPE_BROKEN = 0x103, 0xC0000120, 0xC000014B


class Pipes:
    """A pipe has two sides. Side 0 is the server, or the end for reading. What one side writes, the other reads."""

    def _init_pipes(self):
        self.pipes = {}
        self.pipe_reads = {}
        self.pipe_inputs = []  # The pipe, the side that writes and the program, for each program that got one as input.

    def _new_pipe(self, joined):
        return {"data": (bytearray(), bytearray()), "closed": [False, False], "notify": 0,
                "arrived": [self._object("event", manual=True, signaled=False) for _ in range(2)],
                "joined": self._object("event", manual=True, signaled=joined)}

    def _pipe_end(self, pipe, side):
        return self._object("pipe", pipe=pipe, side=side)

    def _join_pipe(self, name):
        """Open the client side of a named pipe. Returns its handle or 0."""
        pipe = self.pipes.get(name.casefold())
        if pipe is None or pipe["closed"][0]:
            return self.win32.fail(FILE_NOT_FOUND)
        if self._signaled(pipe["joined"]):
            return self.win32.fail(PIPE_BUSY)
        self._set_event(pipe["joined"], True)
        if pipe["notify"]:
            self._finished(pipe["notify"], 0)
            pipe["notify"] = 0
        return self._pipe_end(pipe, 1)

    def _close_pipe(self, handle):
        end = self.objects.get(handle, {})
        if end.get("kind") != "pipe":
            return
        del self.objects[handle]
        if not any(other is end for other in self.objects.values()):  # DuplicateHandle makes more handles for one end.
            self._close_pipe_side(end["pipe"], end["side"])

    def _close_pipe_side(self, pipe, side):
        pipe["closed"][side] = True
        if side == 0 and pipe["notify"]:
            self._finished(pipe["notify"], 0, STATUS_CANCELLED)
            pipe["notify"] = 0
        for target, reading, args, _ in list(self.pipe_reads.values()):
            if target is pipe and reading == side:
                self._finished(args[4], 0, STATUS_CANCELLED)
        self._complete_reads(pipe, side)

    def _give_input(self, handle, program):
        """A started program gets this pipe as its standard input, and holds it when the sample closes its own handle."""
        end = self.objects.get(handle, {})
        if end.get("kind") == "pipe":
            self.objects[self._handle()] = end
            self.pipe_inputs.append((end["pipe"], 1 - end["side"], program))

    def piped_inputs(self):
        """What waits for started programs, as (program, bytes). They are not run, so they read nothing of it."""
        return [(program, bytes(pipe["data"][writer])) for pipe, writer, program in self.pipe_inputs if pipe["data"][writer]]

    def api_CreatePipe(self, a):
        pipe = self._new_pipe(True)
        for side in range(2):
            self._wp(a[side], self._pipe_end(pipe, side))
        return 1

    def api_CreateNamedPipe(self, a, wide):
        name = self._text(a[0], wide)
        if not name.casefold().startswith(PREFIX):
            self.win32.last_error = INVALID_NAME
            return self.INVALID_HANDLE
        self.win32.last_error = 0
        pipe = self.pipes[name.casefold()] = self._new_pipe(False)
        return self._pipe_end(pipe, 0)

    def api_ConnectNamedPipe(self, a):
        pipe = self.objects.get(a[0], {}).get("pipe")
        if pipe is None:
            return self.win32.fail(6)
        if self._signaled(pipe["joined"]):
            return self.win32.fail(PIPE_CONNECTED)
        if a[1]:
            pipe["notify"] = a[1]
            self._pending(a[1])
            return self.win32.fail(IO_PENDING)
        return self._wait([pipe["joined"]], False, 0xFFFFFFFF, lambda _: 1)

    def api_DisconnectNamedPipe(self, a):
        """Let the client go. The server can wait for the next one."""
        end = self.objects.get(a[0], {})
        if end.get("kind") != "pipe":
            return self.win32.fail(6)
        old = end["pipe"]
        self._close_pipe_side(old, 0)
        end["pipe"] = self._new_pipe(False)
        for name in [name for name, pipe in self.pipes.items() if pipe is old]:
            self.pipes[name] = end["pipe"]
        return 1

    def api_WaitNamedPipe(self, a, wide):
        pipe = self.pipes.get(self._text(a[0], wide).casefold())
        if pipe is None or pipe["closed"][0]:
            return self.win32.fail(FILE_NOT_FOUND)
        return self.win32.fail(121) if self._signaled(pipe["joined"]) else 1

    def api_PeekNamedPipe(self, a):
        end = self.objects.get(a[0], {})
        if end.get("kind") != "pipe":
            return self.win32.fail(6)
        pipe, other = end["pipe"], 1 - end["side"]
        data = pipe["data"][other]
        if not data and pipe["closed"][other]:
            return self.win32.fail(BROKEN_PIPE)
        shown = bytes(data[:a[2] & 0xFFFFFFFF]) if a[1] else b""
        if shown:
            self.mu.mem_write(a[1], shown)
        for pointer, value in ((a[3], len(shown)), (a[4], len(data)), (a[5], 0)):
            if pointer:
                self._w32(pointer, value)
        return 1

    def _pending(self, overlapped):
        self._wp(overlapped, STATUS_PENDING, 0)
        self._set_event(self._rp(overlapped + 2 * self.PTR + 8) & ~1, False)

    def _finished(self, overlapped, count, status=0):
        """Fill the OVERLAPPED structure of a transfer that is done already."""
        read = self.pipe_reads.pop(overlapped, None)
        self._wp(overlapped, status, count)
        self._set_event(self._rp(overlapped + 2 * self.PTR + 8) & ~1, True)
        if read and read[3]:
            self._set_event(read[3], True)

    def _read_pipe(self, pipe, writer, a):
        _, buffer, count, result, overlapped = a
        data = pipe["data"][writer]
        if not data and count:
            if overlapped:
                self._finished(overlapped, 0, STATUS_PIPE_BROKEN)
            return self.win32.fail(BROKEN_PIPE)
        chunk = bytes(data[:count])
        if chunk:
            self.mu.mem_write(buffer, chunk)
            del data[:len(chunk)]
        self._set_event(pipe["arrived"][writer], bool(data) or pipe["closed"][writer])
        if result:
            self._w32(result, len(chunk))
        if overlapped:
            self._finished(overlapped, len(chunk))
        return 1

    def _complete_reads(self, pipe, writer):
        data = pipe["data"][writer]
        for target, reader, args, _ in list(self.pipe_reads.values()):
            if target is pipe and reader != writer and (data or pipe["closed"][writer]):
                self._read_pipe(pipe, writer, args)
        self._set_event(pipe["arrived"][writer], bool(data) or pipe["closed"][writer])

    def _file_transfer(self, name, a):
        file, overlapped = self.win32.files.get(a[0]), a[4]
        if file is None or not overlapped:
            return self.win32.handle(name, a[:5])
        start = self._u32(overlapped + 2 * self.PTR) | self._u32(overlapped + 2 * self.PTR + 4) << 32
        file["pos"] = len(file["data"]) if start == (1 << 64) - 1 else start
        before = file["pos"]
        done = self.win32.handle(name, a[:5])
        if done:
            self._finished(overlapped, file["pos"] - before)
        return done

    def api_ReadFile(self, a):
        end = self.objects.get(a[0], {})
        if end.get("kind") != "pipe":
            return self._file_transfer("ReadFile", a)
        pipe, other = end["pipe"], 1 - end["side"]
        args = (a[0], a[1], a[2] & 0xFFFFFFFF, a[3], a[4])
        if not args[2] or pipe["data"][other] or pipe["closed"][other]:
            return self._read_pipe(pipe, other, args)
        if a[4]:
            if len(self.pipe_reads) >= MAX_PENDING_READS or a[4] in self.pipe_reads:
                return self.win32.fail(87)
            self._pending(a[4])
            self.pipe_reads[a[4]] = pipe, end["side"], args, 0
            return self.win32.fail(IO_PENDING)
        return self._wait([pipe["arrived"][other]], False, 0xFFFFFFFF, lambda _: self._read_pipe(pipe, other, args))

    def api_WriteFile(self, a):
        end, count = self.objects.get(a[0], {}), a[2] & 0xFFFFFFFF
        if end.get("kind") != "pipe":
            return self._file_transfer("WriteFile", a)
        pipe, side = end["pipe"], end["side"]
        if pipe["closed"][1 - side] or len(pipe["data"][side]) + count > MAX_WAITING:
            return self.win32.fail(NO_DATA)
        hold = getattr(self, "_hold", None)  # The emulators have one budget for all they keep.
        if hold and not hold(count):
            return self.win32.fail(8)
        pipe["data"][side].extend(self._bytes(a[1], count))
        self._complete_reads(pipe, side)
        if a[3]:
            self._w32(a[3], count)
        if a[4]:
            self._finished(a[4], count)
        return 1

    def api_GetOverlappedResult(self, a):
        def result(_):
            status = self._rp(a[1])
            if status:
                return self.win32.fail({STATUS_PENDING: IO_INCOMPLETE, STATUS_CANCELLED: 995,
                                        STATUS_PIPE_BROKEN: BROKEN_PIPE}.get(status, 87))
            self._w32(a[2], self._rp(a[1] + self.PTR))
            return 1

        overlapped = a[1]
        if a[3] and self._rp(overlapped) == STATUS_PENDING:
            event = self._rp(overlapped + 2 * self.PTR + 8) & ~1
            if not event:
                end = self.objects.get(a[0], {})
                pipe = end.get("pipe")
                if pipe and pipe["notify"] == overlapped:
                    event = pipe["joined"]
                elif overlapped in self.pipe_reads:
                    target, side, args, event = self.pipe_reads[overlapped]
                    if not event:
                        event = self._object("event", manual=True, signaled=False)
                        self.pipe_reads[overlapped] = target, side, args, event

                    def finish(value):
                        self.objects.pop(event, None)
                        return result(value)

                    return self._wait([event], False, 0xFFFFFFFF, finish)
            if event:
                return self._wait([event], False, 0xFFFFFFFF, result)
        return result(0)
