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
import unpack_network
from unpack_oep import NothingUnpacked
from unpack_start import Launch
import unpack_unicorn
from unpack_unicorn_ext import (ATOMIC_DIR, BackendLog, MAX_DUMPS, atomic_write, lost_record, merge_payload_record,
                                payload_rank, strongest_lost)

GRACE = 15  # Seconds after the emulation time for saving payloads and rebuilding imports.
MAX_RUNS, SHORTEST_RUN = 4, 5
RUNNABLE = 3  # The worth of a run that gave a program. Nothing better comes from following more starts.
METHOD = "fork" if "fork" in multiprocessing.get_all_start_methods() else "spawn"


def _worth(result, folder, data):
    """How much a run recovered: 3 for a program that ran, 2 for code that ran, 1 for an image or what was only released, or 0."""
    if isinstance(result, NothingUnpacked):
        return 0
    if result[1] is not None and result[4].get("oep_reason") is not None:
        return RUNNABLE
    worth = int(result[1] is not None or (folder / "unpacked.bin").is_file())
    for item in result[4].get("dumped_payloads", ()):
        if not (item["kind"] == "pe" and is_itself((folder / item["path"]).read_bytes(), item["origin"], data)):
            ran = {"pe": RUNNABLE, "file": 1}.get(item["kind"], 2) if item.get("started") else 1
            worth = max(worth, ran)
    return worth


def _gather(best, chosen, runs, data):
    """Add the programs and files that the other runs released to the best one. runs has (folder, details) of each."""
    items = best.setdefault("dumped_payloads", [])
    known = {item["sha256"]: item for item in items}
    sources = {}
    for number, (folder, details) in enumerate(runs, 1):
        for item in details.get("dumped_payloads", ()) if folder != chosen else ():
            source = folder / item["path"]
            if not source.is_file():
                continue
            prior = known.get(item["sha256"])
            if prior is not None:
                # The same bytes may have run under another name in this run.
                merged = merge_payload_record(prior, item)
                prior.clear()
                prior.update(merged)
            elif not (item["kind"] == "pe" and is_itself(source.read_bytes(), item["origin"], data)):
                known[item["sha256"]] = dict(item)
                sources[item["sha256"]] = (source, number)
    ranked = sorted(known.values(), key=payload_rank, reverse=True)
    kept, omitted = ranked[:2 * MAX_DUMPS], ranked[2 * MAX_DUMPS:]
    lost = strongest_lost([*best.get("lost_payloads", ()), *filter(None, map(lost_record, omitted))])
    if lost:
        best["lost_payloads"] = lost
    for item in omitted:
        if item["sha256"] not in sources:
            (chosen / item["path"]).unlink(missing_ok=True)
    for item in kept:
        if item["sha256"] not in sources:
            continue
        source, number = sources[item["sha256"]]
        path = f"dumped/run{number}-{source.name}"
        (chosen / "dumped").mkdir(exist_ok=True)
        source.replace(chosen / path)
        item["path"] = path
    items[:] = kept
    if omitted:
        best["payloads_left_out"] = best.get("payloads_left_out", 0) + len(omitted)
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


def follow_starts(pe, start, destination, timeout, sys32_dir, checkpoint=None):
    """Run a sample, and again the way it starts its own file, until one run gives a program. Returns the best run.

    A sample that another program started in several ways runs in each of them. What the runs released is put together.
    """
    deadline = time.monotonic() + timeout
    ways = start.others
    data, waiting, seen, commands, restarts, runs = start.data, [start, *ways], set(), [], [], []
    best, most, chosen = None, -1, None
    errors = []
    attempted = 0
    while waiting and attempted < MAX_RUNS and (not runs or deadline - time.monotonic() > SHORTEST_RUN):
        start = waiting.pop(0)
        if start.state() in seen:
            continue
        seen.add(start.state())
        attempted += 1
        folder = destination / f"run{attempted}"
        source_overlay = None
        restart = attempted > 1 and start not in ways  # The others are how something else starts it, or a try of Peelback.
        try:
            if restart and checkpoint is not None:
                atomic_write(folder / "early" / "restart", b"")
            image = pe if start.data == data else type(pe).parse(start.data)
            if image is not pe:
                _, overlay = image.appended(start.data)
                if overlay != pe.appended(data)[1]:
                    source_overlay = overlay
                    if checkpoint is not None:
                        atomic_write(folder / "early" / "source-overlay.bin", overlay)
            left = (deadline - time.monotonic()) / (1 + sum(way in ways for way in waiting))
            result = unpack_unicorn.run_unicorn_unpack(start.data, image, start, folder, timeout=max(left, 1), sys32_dir=sys32_dir)
            details = result[4]
        except NothingUnpacked as exc:
            result, details = exc.with_traceback(None), exc.details
        except Exception as exc:
            if not runs:
                raise
            errors.append(f"{type(exc).__name__}: {exc}")
            continue  # What the earlier runs and this run saved still counts.
        if details.get("emulator_error"):
            errors.append(details["emulator_error"])
        waiting += details.pop("starts", ())
        if checkpoint is not None:
            checkpoint(folder, result, start.command, start not in ways)
        elif source_overlay is not None:
            details["source_overlay"] = source_overlay
        commands.append(start.command)
        restarts += [start.command] * restart
        runs.append((folder, details))
        worth = _worth(result, folder, data)
        if worth > most or worth == most and start not in ways:  # A later step of the same loader says more.
            best, most, chosen = result, worth, folder
        if worth == RUNNABLE and result[1] is None:
            waiting = [way for way in waiting if way in ways]  # A changed copy is a payload with a layer of its own.
        elif worth == RUNNABLE and details.get("oep_reason") is not None:
            # An unpacked program goes on as a layer of its own, which starts in all of these ways again.
            waiting.clear()
        gc.collect()  # The hooks of the finished emulator refer to it, so its memory is only free after this.
    if checkpoint is not None:
        return errors
    return _finish(best, chosen, destination, data, commands, restarts, runs, errors)


def _merge_evidence(details, runs):
    """Keep what any of the runs could not keep or model, not only what the best one says."""
    all_details = [run for _, run in runs]
    lost = strongest_lost(item for run in all_details for item in run.get("lost_payloads", ()))
    if lost:
        details["lost_payloads"] = lost
    # The runs repeat each other, so their sum would count a payload several times.
    left_out = max(run.get("payloads_left_out", 0) for run in all_details)
    if left_out:
        details["payloads_left_out"] = left_out
    for name in ("anti_checks", "model_errors", "unimplemented_apis"):
        found = [run[name] for run in all_details if run.get(name)]
        if found and isinstance(found[0], dict):
            details[name] = {key: max(other[key] for other in found if key in other) for items in found for key in items}
        elif found:
            merged = details[name] = []
            for item in (item for items in found for item in items):
                if item not in merged:
                    merged.append(item)


def _merge_network(runs, chosen, artifacts):
    """Put the network records of all runs into the folder of the best one."""
    logs = []
    for folder, _ in runs:
        try:
            logs.append(json.loads((folder / "network.json").read_text(encoding="utf-8")))
        except (OSError, ValueError):
            pass  # A run that ended early wrote none.
    if not logs:
        return
    try:
        chosen.mkdir(parents=True, exist_ok=True)
        record = unpack_network.write_merged(chosen, logs)
    except OSError:
        return  # The record of the best run stays.
    artifacts[:] = [item for item in artifacts if item["name"] != record["name"]] + [record]


def _finish(best, chosen, destination, data, commands, restarts, runs, errors):
    details = best.details if isinstance(best, NothingUnpacked) else best[4]
    if errors:
        details["emulator_error"] = "; ".join(dict.fromkeys(errors))
    if len(runs) > 1:
        _merge_evidence(details, runs)
        _merge_network(runs, chosen, [] if isinstance(best, NothingUnpacked) else best[3])
        details.update(behavior=_merge([run for _, run in runs]), restarts=restarts)
        if not isinstance(best, NothingUnpacked):
            _gather(details, chosen, runs, data)
        log = BackendLog()
        for (folder, _), command in zip(runs, commands):
            try:
                with (folder / "backend.log").open("rb") as stream:
                    content = stream.read(log.LIMIT).decode("utf-8", "backslashreplace")
            except OSError:
                continue
            log.append(f"{folder.name}: {command}")
            for line in content.splitlines():
                log.append(line)
        try:
            log.write(chosen / "backend.log")
        except OSError:
            pass  # A diagnostic log must not cost the artifacts.
    for item in list(chosen.iterdir()) if chosen.is_dir() else ():
        item.replace(destination / item.name)
    for index in range(MAX_RUNS):
        shutil.rmtree(destination / f"run{index + 1}", ignore_errors=True)
    if isinstance(best, NothingUnpacked):
        raise best
    return best


def _checkpoint(folder, result, command, prefer_later):
    if isinstance(result, NothingUnpacked):
        record = {"nothing": str(result), "details": result.details}
    else:
        _, _, oep, artifacts, details = result
        record = {"oep": oep, "artifacts": artifacts, "details": details}
    atomic_write(folder / "result.json", json.dumps(dict(record, command=command, prefer_later=prefer_later)).encode("utf-8"))


def _read_run(folder, data, ending):
    """What one run saved: its result, or else what its record says it had saved when it ended."""
    path, early = folder / "result.json", folder / "early"
    journal = early / "evidence.json"
    saved = json.loads(journal.read_text(encoding="utf-8")) if journal.is_file() else None

    def present(items):
        return [item for item in items if (folder / item["path"]).is_file()]

    if path.is_file():
        record = json.loads(path.read_text(encoding="utf-8"))
        path.unlink()
    elif saved is None:
        return None
    else:
        image = (folder / "unpacked.bin").is_file()
        details = {key: saved[key] for key in ("arch", "behavior", "oep_reason", "started_files") if key in saved}
        details.update(ended=ending, dumped_payloads=present(saved.get("carved_payloads", ())),
                       payloads_left_out=saved.get("carving_missed", saved["payloads_left_out"]))
        record = {"details": details, "command": saved["command"], "prefer_later": False,
                  "oep": saved.get("oep") if image else None,
                  "artifacts": [item for item in saved.get("artifacts", ()) if (folder / item["name"]).is_file()]}
    details = record["details"]
    if saved is not None and saved.get("lost_payloads"):
        details["lost_payloads"] = saved["lost_payloads"]
    if "dumped_payloads" in details:
        details["dumped_payloads"] = present(details["dumped_payloads"])
    if saved is not None and not saved.get("carving_complete"):
        # The run did not collect everything, so what it saved on the way counts too.
        details["dumped_payloads"] = details.get("dumped_payloads") or present(saved.get("carved_payloads", ()))
        _gather(details, folder, [(folder, details), (early, {"dumped_payloads": saved["dumped_payloads"]})], data)
        if details["dumped_payloads"] and record.pop("nothing", None) is not None:
            record.update(oep=None, artifacts=[])
    # The rename commits the whole file, even if the process died before the next journal record.
    record["rebuilt"] = (folder / "rebuilt.exe").is_file()
    record["restart"] = (early / "restart").is_file()
    overlay = early / "source-overlay.bin"
    if overlay.is_file():
        details["source_overlay"] = overlay.read_bytes()
    shutil.rmtree(early, ignore_errors=True)
    for temporary in list(folder.rglob(ATOMIC_DIR)):
        shutil.rmtree(temporary, ignore_errors=True)  # A write that the end of the process cut off.
    return record


def _work(connection, pe, start, destination, timeout, sys32_dir):
    try:
        # When memory runs out, Linux should end this process and not the one that writes the report.
        Path("/proc/self/oom_score_adj").write_text("1000")
    except OSError:
        pass  # Not Linux.
    try:
        reply = {"errors": follow_starts(pe, start, destination, timeout, sys32_dir, _checkpoint)}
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
        return "The emulator was killed (SIGKILL)"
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
    except (EOFError, OSError):
        pass  # The process ended without an answer.
    finally:
        if late:
            process.kill()
        process.join()
        receiver.close()
    error = _ended(process, late, timeout) if reply is None else (reply.get("details") or {}).get("emulator_error")
    errors, commands, runs = (reply or {}).get("errors", []), [], []
    restarts = []
    if error:
        errors.append(error)
    best, most, chosen = None, -1, None
    for number in range(1, MAX_RUNS + 1):
        folder = destination / f"run{number}"
        record = _read_run(folder, start.data, "time" if late else "crash")
        if record is None:
            continue
        details = record["details"]
        result = (NothingUnpacked(record["nothing"], details) if "nothing" in record else
                  (None, True if record["rebuilt"] else None, record["oep"], record["artifacts"], details))
        worth = _worth(result, folder, start.data)
        if worth > most or worth == most and record["prefer_later"]:
            best, most, chosen = result, worth, folder
        commands.append(record["command"])
        restarts += [record["command"]] * record["restart"]
        runs.append((folder, details))
    if not runs:
        shutil.rmtree(destination, ignore_errors=True)
        if reply is None:
            raise RuntimeError(error)
        raise NothingUnpacked(reply["nothing"], reply["details"])
    _, rebuilt, oep, artifacts, details = _finish(best, chosen, destination, start.data, commands, restarts, runs, errors)
    image = destination / "unpacked.bin"
    mapped = image.read_bytes() if image.is_file() else b""
    if rebuilt:  # The caller saves this one under its own name.
        path = destination / "rebuilt.exe"
        rebuilt = path.read_bytes()
        path.unlink()
        artifacts = [item for item in artifacts if item["name"] != "rebuilt.exe"]
    return mapped, rebuilt, oep, artifacts, details
