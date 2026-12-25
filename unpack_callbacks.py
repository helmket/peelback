"""Ways in which Windows runs code for a program, shared by both emulators.

Thread pool work, timers, registered waits, fibers, the clean-up of thread-local storage and services all take
a function that Windows calls later. Loaders use them to start a payload without a call that points to it.
A host class provides what unpack_waits needs and

    _new_thread(start, arguments)      create a thread, returns its handle or 0
    _delay_thread(handle, wait)        let a new thread begin once this wait is over
    _call_guest(routine, *arguments)   call guest code in place of the running API, whose result this returns
    _notify_guest(routine, *arguments) the same for code without a result. The API returns 1.
"""

from unpack_waits import DWORD, WAIT_TIMEOUT, Waits

MAX_CALLBACK_WAIT = 30_000  # Milliseconds that waiting for the callbacks of a thread pool object takes at most.
SERVICE_STOPPED, SERVICE_RUNNING = 1, 4
SERVICES_KEY = "HKLM\\System\\CurrentControlSet\\Services\\"
NOT_A_SERVICE, NO_SUCH_SERVICE = 1063, 1060


class Callbacks(Waits):
    def _init_callbacks(self):
        self.tls_cleanup = {}
        self.services = {}
        self.service_done = None

    def _start_later(self, handle, routine, arguments, milliseconds, timeout_value=0):
        """Run a callback in a thread of its own when something is signaled. Returns the thread's handle or 0."""
        target = self._new_thread(routine, arguments)
        if not target:
            return 0
        thread = self._thread_of(target)

        def finished(result):
            if result == WAIT_TIMEOUT:
                if self.PTR == 4:
                    self._wp(thread["esp"] + self.PTR * len(arguments), timeout_value)
                else:
                    thread["arguments"][-1] = timeout_value
            return result

        wait = self._new_wait([handle] if handle else [], milliseconds=milliseconds, finish=finished if timeout_value else None)
        self._delay_thread(target, wait)
        return target

    def api_QueueUserWorkItem(self, a):
        return 1 if self._new_thread(a[0], [a[1]]) else 0

    def api_CreateTimerQueueTimer(self, a):
        thread = self._start_later(0, a[2], [a[3], 1], a[4])
        if a[0]:
            self._wp(a[0], thread)
        return 1 if thread else 0

    def api_RegisterWaitForSingleObject(self, a):
        thread = self._start_later(a[1], a[2], [a[3], 0], a[4], timeout_value=1 if a[4] & DWORD != DWORD else 0)
        if a[0]:
            self._wp(a[0], thread)
        return 1 if thread else 0

    # Thread pool objects. A callback gets its instance, the context and the object.

    def api_CreateThreadpoolWork(self, a):
        return self._object("work", routine=a[0], context=a[1], threads=[])

    api_CreateThreadpoolTimer = api_CreateThreadpoolWait = api_CreateThreadpoolWork

    def _submit(self, work, handle, milliseconds):
        item = self.objects.get(work, {})
        if item.get("kind") == "work":
            arguments = [0x10, item["context"], work]
            if handle:
                arguments.append(0)
            timeout_value = WAIT_TIMEOUT if handle and milliseconds != DWORD else 0
            thread = self._start_later(handle, item["routine"], arguments, milliseconds, timeout_value)
            item["threads"] += [thread] if thread else []
        return 0

    def api_SubmitThreadpoolWork(self, a):
        return self._submit(a[0], 0, 0)

    def api_TrySubmitThreadpoolCallback(self, a):
        return 1 if self._new_thread(a[0], [0x10, a[1]]) else 0

    def api_SetThreadpoolTimer(self, a):
        return self._submit(a[0], 0, max(self._due(a[1]) - self.win32.clock(), 0)) if a[1] else 0

    def api_SetThreadpoolWait(self, a):
        limit = max(self._due(a[2]) - self.win32.clock(), 0) if a[2] else DWORD
        return self._submit(a[0], a[1], limit) if a[1] else 0

    def api_WaitForThreadpoolWorkCallbacks(self, a):
        threads = self.objects.get(a[0], {}).get("threads", ())
        return self._wait(threads, True, MAX_CALLBACK_WAIT) if threads else self.api_SwitchToThread(a)

    api_WaitForThreadpoolTimerCallbacks = api_WaitForThreadpoolWaitCallbacks = api_WaitForThreadpoolWorkCallbacks

    # The same thread pool as ntdll offers it

    def api_TpAllocWork(self, a):
        self._wp(a[0], self.api_CreateThreadpoolWork(a[1:]))
        return 0

    api_TpAllocTimer = api_TpAllocWait = api_TpAllocWork
    api_TpPostWork, api_TpSetTimer, api_TpSetWait = api_SubmitThreadpoolWork, api_SetThreadpoolTimer, api_SetThreadpoolWait
    api_TpWaitForWork = api_TpWaitForTimer = api_TpWaitForWait = api_WaitForThreadpoolWorkCallbacks

    def api_TpSimpleTryPost(self, a):
        return 0 if self.api_TrySubmitThreadpoolCallback(a) else 0xC0000017

    def api_RtlQueueWorkItem(self, a):
        return 0 if self.api_QueueUserWorkItem(a) else 0xC0000017

    def api_RtlRegisterWait(self, a):
        return 0 if self.api_RegisterWaitForSingleObject(a) else 0xC0000017

    def api_RtlCreateTimer(self, a):
        return 0 if self.api_CreateTimerQueueTimer((a[1], a[0], *a[2:])) else 0xC0000017

    # Fibers

    def api_ConvertThreadToFiber(self, a):
        return self.api_CreateFiber([0, 0, a[0]])

    def api_CreateFiber(self, a):
        return self._object("fiber", routine=a[1], context=a[2])

    def api_ConvertThreadToFiberEx(self, a):
        return self.api_ConvertThreadToFiber(a)

    def api_CreateFiberEx(self, a):
        return self.api_CreateFiber([0, a[3], a[4]])

    def api_SwitchToFiber(self, a):
        fiber = self.objects.get(a[0], {})
        routine, fiber["routine"] = fiber.get("routine"), 0
        return self._call_guest(routine, fiber["context"]) if routine else 0

    # Fiber-local storage, whose clean-up functions run when a slot is freed

    def api_FlsAlloc(self, a):
        index = self.api_TlsAlloc(a)
        if a[0]:
            self.tls_cleanup[index] = a[0]
        return index

    def api_FlsSetValue(self, a):
        return self.api_TlsSetValue(a)

    def api_FlsGetValue(self, a):
        return self.api_TlsGetValue(a)

    def api_FlsFree(self, a):
        routine, value = self.tls_cleanup.pop(a[0] & DWORD, 0), self.api_TlsGetValue(a)
        return self._notify_guest(routine, value) if routine and value else 1

    # Services

    def api_OpenSCManager(self, a, wide):
        return self._object("service manager")

    def api_CreateService(self, a, wide):
        name, command = self._text(a[1], wide, 256), self._text(a[7], wide)
        self._note_registry(SERVICES_KEY + name, "ImagePath", command)
        self.services[name.casefold()] = {"command": command, "state": SERVICE_STOPPED}
        return self._object("service", name=name.casefold())

    def api_OpenService(self, a, wide):
        name = self._text(a[1], wide, 256).casefold()
        return self._object("service", name=name) if name in self.services else self.win32.fail(NO_SUCH_SERVICE)

    def _service(self, handle):
        return self.services.get(self.objects.get(handle, {}).get("name"))

    def api_StartService(self, a, wide):
        service = self._service(a[0])
        if service is None:
            return self.win32.fail(6)
        service["state"] = SERVICE_RUNNING
        self._launch(service["command"], service=True)
        return 1

    def _give_status(self, handle, buffer, more=()):
        service = self._service(handle)
        if service is None:
            return self.win32.fail(6)
        self._w32(buffer, 0x10, service["state"], 1, 0, 0, 0, 0, *more)
        return 1

    def api_ControlService(self, a):
        service = self._service(a[0])
        if service and a[1] & DWORD == 1:
            service["state"] = SERVICE_STOPPED
        return self._give_status(a[0], a[2])

    def api_QueryServiceStatus(self, a):
        return self._give_status(a[0], a[1])

    def api_QueryServiceStatusEx(self, a):
        self._w32(a[4], 36)
        return self._give_status(a[0], a[2], (0x1A2C, 0)) if a[3] & DWORD >= 36 else self.win32.fail(122)

    def api_StartServiceCtrlDispatcher(self, a, wide):
        """Run the service like Windows does, when the service manager could have started this program."""
        installs = any(name.startswith("CreateService") for info in self.imports.values() for name in info["funcs"])
        if installs and not self.start.service:
            return self.win32.fail(NOT_A_SERVICE)
        arguments = self._heap(2 * self.PTR)
        self._wp(arguments, self._rp(a[0]), 0)
        self.service_done = self._object("event", manual=True, signaled=False)
        self._new_thread(self._rp(a[0] + self.PTR), [1, arguments])
        return self._wait([self.service_done], False, DWORD, lambda result: 1)

    def api_RegisterServiceCtrlHandler(self, a, wide):
        return self._object("service status")

    api_RegisterServiceCtrlHandlerEx = api_RegisterServiceCtrlHandler

    def api_SetServiceStatus(self, a):
        if self.service_done and self._u32(a[1] + 4) == SERVICE_STOPPED:
            self._set_event(self.service_done, True)
        return 1
