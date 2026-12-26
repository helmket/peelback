"""Download the Windows files the vmpunpack emulator needs. They may not be redistributed, so only the user does this."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / "vmpunpack" / "vmpunpack"))
import setup_engine


def main():
    folder = Path(__file__).resolve().parents[1] / "vmpunpack-root"
    if (folder / "root" / "registry").is_dir():
        print("Already downloaded. To download again, remove the volume peelback_vmpunpack-root first.")
        return
    setup_engine._HERE = setup_engine.EMUROOT = str(folder)
    archive = folder / "root.zip"
    print("sha256", setup_engine.download(setup_engine.ROOT_URL, str(archive)))
    setup_engine.unpack_root(str(archive))
    archive.unlink()


if __name__ == "__main__":
    main()
