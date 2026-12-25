"""Run the emulator in a process of its own, and follow a sample that starts itself again.

A sample decides how much memory and time its emulation takes, and a fault in Unicorn's native code ends the
whole process. Here that costs one emulator run, never the report with everything found without it.
"""

import gc
import json
import multiprocessing
from pathlib import Path
import shutil
import time

from unpack_carve import is_itself
from unpack_formats import FormatError
from unpack_oep import NothingUnpacked
from unpack_start import Launch
import unpack_unicorn
from unpack_unicorn_ext import MAX_COPIES, MAX_DUMPS

GRACE = 15  # Seconds after the emulation time for saving payloads and rebuilding imports.
MAX_RUNS, SHORTEST_RUN = 4, 5
RUNNABLE = 3  # The worth of a run that gave a program. Nothing better comes from following more starts.
METHOD = "fork" if "fork" in multiprocessing.get_all_start_methods() else "spawn"


def _worth(result, folder, data):
    """How much a run recovered: 3 for a program that ran, 2 for code that ran, 1 for what was only released, or 0."""
    if isinstance(result, NothingUnpacked):
        return 0
    if result[1] is not None:
        return RUNNABLE
    worth = 0
    for item in result[4]["dumped_payloads"]:
        if not (item["kind"] == "pe" and is_itself((folder / item["path"]).read_bytes(), item["origin"], data)):
            ran = {"pe": RUNNABLE, "file": 1}.get(item["kind"], 2) if item.get("started") else 1
            worth = max(worth, ran)
    return worth


def _gather(best, chosen, runs, data):
    """Add the programs and files that the other runs released to the best one. runs has (folder, details) of each."""
    items = best["dumped_payloads"]
    known = {item["sha256"]: item for item in items}
    for number, (folder, details) in enumerate(runs, 1):
        for item in details.get("dumped_payloads", ()) if folder != chosen else ():
            source = folder / item["path"]
            prior = known.get(item["sha256"])
            if prior is not None:
                # The same bytes may have run under another name in this run.
                origins = [prior["origin"], *prior.get("copies", ()), item["origin"], *item.get("copies", ())]
                if not prior.get("started") and (item.get("started") or item.get("scheduled") and not prior.get("scheduled")):
                    prior.pop("scheduled", None)
                    prior.update(item, path=prior["path"])
                copies = [origin for origin in dict.fromkeys(origins) if origin != prior["origin"]]
                if copies:
                    prior["copies"] = copies[:MAX_COPIES]
            elif (item["kind"] in ("pe", "file") and len(items) < 2 * MAX_DUMPS and
                  not (item["kind"] == "pe" and is_itself(source.read_bytes(), item["origin"], data))):
                path = f"dumped/run{number}-{source.name}"
                (chosen / "dumped").mkdir(exist_ok=True)
                source.replace(chosen / path)
                known[item["sha256"]] = {**item, "path": path}
                items.append(known[item["sha256"]])
    launches = dict.fromkeys(Launch(**item) for _, details in runs for item in details.get("started_files", ()))
    best["started_files"] = [dict(vars(launch), order=index) for index, launch in enumerate(launches)]


def _merge(runs):
    """What all runs did together, without repeating what two of them did."""
    merged = {}
    for run in runs:
        for name, items in run.get("behavior", {}).items():
            kept = merged.setdefault(name, [])
            kept += [item for item in items if item not in kept]
    return merged


def follow_starts(pe, start, destination, timeout, sys32_dir):
    """Run a sample, and again the way it starts its own file, until one run gives a program. Returns the best run.

    A sample that another program started in several ways runs in each of them. What the runs released is put together.
    """
    deadline = time.monotonic() + timeout
    ways = start.others
    data, waiting, seen, commands, runs, folders = start.data, [start, *ways], set(), [], [], []
    best, most, chosen = None, -1, None
    errors = []
    while waiting and len(runs) < MAX_RUNS and (not runs or deadline - time.monotonic() > SHORTEST_RUN):
        start = waiting.pop(0)
        if start.state() in seen:
            continue
        seen.add(start.state())
        folder = destination / f"run{len(runs) + 1}"
        try:
            image = pe if start.data == data else type(pe).parse(start.data)
            left = (deadline - time.monotonic()) / (1 + sum(way in ways for way in waiting))
            result = unpack_unicorn.run_unicorn_unpack(start.data, image, start, folder, timeout=max(left, 1), sys32_dir=sys32_dir)
            details = result[4]
        except NothingUnpacked as exc:
            result, details = exc.with_traceback(None), exc.details
        except Exception as exc:
            if not runs:
                raise
            errors.append(f"{type(exc).__name__}: {exc}")
            shutil.rmtree(folder, ignore_errors=True)
            continue  # What the earlier runs gave still counts.
        if details.get("emulator_error"):
            errors.append(details["emulator_error"])
        waiting += details.pop("starts", ())
        commands.append(start.command)
        runs.append(details)
        folders.append(folder)
        worth = _worth(result, folder, data)
        if worth > most or worth == most and start not in ways:  # A later step of the same loader says more.
            best, most, chosen = result, worth, folder
        if worth == RUNNABLE:
            # An unpacked program goes on as a layer of its own, which starts in all of these ways again.
            waiting = [way for way in waiting if way in ways] if result[1] is None else []
        gc.collect()  # The hooks of the finished emulator refer to it, so its memory is only free after this.
    details = best.details if isinstance(best, NothingUnpacked) else best[4]
    if errors:
        details["emulator_error"] = "; ".join(dict.fromkeys(errors))
    if len(runs) > 1:
        details.update(behavior=_merge(runs), restarts=commands[1:])
        if not isinstance(best, NothingUnpacked):
            _gather(details, chosen, list(zip(folders, runs)), data)
        logs = [destination / f"run{index + 1}" / "backend.log" for index in range(len(runs))]
        text = "".join(f"Run {index + 1}: {command}\n{log.read_text(encoding='utf-8')}"
                       for index, (command, log) in enumerate(zip(commands, logs)) if log.is_file())
        (chosen / "backend.log").write_bytes(text.encode("utf-8"))
    for item in list(chosen.iterdir()) if chosen.is_dir() else ():
        item.replace(destination / item.name)
    for index in range(MAX_RUNS):
        shutil.rmtree(destination / f"run{index + 1}", ignore_errors=True)
    if isinstance(best, NothingUnpacked):
        raise best
    return best


def _work(connection, pe, start, destination, timeout, sys32_dir):
    try:
        # When memory runs out, Linux should end this process and not the one that writes the report.
        Path("/proc/self/oom_score_adj").write_text("1000")
    except OSError:
        pass  # Not Linux.
    try:
        _, rebuilt, oep, artifacts, details = follow_starts(pe, start, destination, timeout, sys32_dir)
        reply = {"oep": oep, "artifacts": artifacts, "details": details, "rebuilt": rebuilt is not None}
    except NothingUnpacked as exc:
        reply = {"nothing": str(exc), "details": exc.details}
    except (FormatError, OSError) as exc:
        reply = {"nothing": str(exc), "details": {}}
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        reply = {"nothing": error, "details": {"emulator_error": error}}
    connection.send_bytes(json.dumps(reply).encode("utf-8"))


def _ended(process, late, timeout):
    if late:
        return f"The emulator was stopped {GRACE} seconds after its limit of {timeout:.0f} seconds"
    if process.exitcode == -9:
        return "The emulator was killed, most likely because the sample used up the memory"
    return f"The emulator crashed (exit code {process.exitcode})"


def run_unicorn(pe, start, destination, timeout, sys32_dir=None):
    """Like follow_starts, with RuntimeError if the emulator process dies or times out."""
    context = multiprocessing.get_context(METHOD)
    receiver, sender = context.Pipe(duplex=False)
    process = context.Process(target=_work, args=(sender, pe, start, destination, timeout, sys32_dir), daemon=True)
    process.start()
    sender.close()
    reply, late = None, False
    try:
        late = not receiver.poll(max(5, timeout) + GRACE)
        if not late:
            reply = json.loads(receiver.recv_bytes())
    except EOFError:
        pass  # The process ended without an answer.
    finally:
        if late:
            process.kill()
        process.join()
        receiver.close()
    if reply is None:
        shutil.rmtree(destination, ignore_errors=True)
        raise RuntimeError(_ended(process, late, timeout))
    if "nothing" in reply:
        raise NothingUnpacked(reply["nothing"], reply["details"])
    mapped = (destination / "unpacked.bin").read_bytes()
    rebuilt, artifacts = None, reply["artifacts"]
    if reply["rebuilt"]:  # The caller saves this one under its own name.
        rebuilt = (destination / "rebuilt.exe").read_bytes()
        (destination / "rebuilt.exe").unlink()
        artifacts = [item for item in artifacts if item["name"] != "rebuilt.exe"]
    return mapped, rebuilt, reply["oep"], artifacts, reply["details"]
