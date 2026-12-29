"""
Start a demonstration from a clean state.

Run it with the dashboard and the backup script stopped. The current files,
vault and logs are moved into old_demo_<time>/, never deleted.

Usage:
    python prepare_demo.py
"""
import shutil
from datetime import datetime
from pathlib import Path

from core.config import LOG_DIR, VAULT_DIR

ROOT = Path(__file__).resolve().parent
FILES = ROOT / "my_important_files"

SAMPLES = {
    "student_marks.csv": "roll,name,marks\n" + "".join(f"{i},Student {i},{60 + i}\n" for i in range(1, 21)),
    "project_notes.txt": "CipherTrap project notes. Keep this file safe.\n" * 20,
    "fee_records.csv": "roll,paid,balance\n" + "".join(f"{i},5000,0\n" for i in range(1, 21)),
    "timetable.txt": "Monday to Saturday: classes from 3 PM to 10 PM.\n" * 15,
    "address_book.txt": "Sample contact entry for the demonstration.\n" * 25,
    "lab_report.txt": "Experiment result recorded for the lab report.\n" * 30,
}


def main() -> None:
    old = ROOT / f"old_demo_{datetime.now():%Y%m%d_%H%M%S}"
    for folder in (FILES, ROOT / "my_important_files_restored", VAULT_DIR, LOG_DIR):
        if folder.exists():
            old.mkdir(exist_ok=True)
            shutil.move(str(folder), str(old / folder.name))
    FILES.mkdir()
    for name, text in SAMPLES.items():
        (FILES / name).write_text(text)
    if old.exists():
        print(f"Old files, vault and logs moved to {old.name}/")
    print(f"Created {len(SAMPLES)} fresh files in {FILES.name}/. Now start the dashboard.")


if __name__ == "__main__":
    main()
