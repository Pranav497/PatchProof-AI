
from src.patch_applier import create_backup, apply_patch
from src.patch_generator import generate_patch


# BACKUP TESTS

def test_creates_backup(tmp_path):
    original = tmp_path / "requirements.txt"
    original.write_text("requests==2.19.0\n", encoding="utf-8")

    result = create_backup(original)

    backup = tmp_path / "requirements.txt.patchproof.bak"

    assert result["status"] == "success"
    assert backup.exists()
    assert backup.read_text(encoding="utf-8") == "requests==2.19.0\n"
    assert original.read_text(encoding="utf-8") == "requests==2.19.0\n"


def test_rejects_missing_file(tmp_path):
    missing = tmp_path / "missing.txt"

    result = create_backup(missing)

    assert result["status"] == "error"
    assert "does not exist" in result["error"]


def test_does_not_overwrite_existing_backup(tmp_path):
    original = tmp_path / "requirements.txt"
    backup = tmp_path / "requirements.txt.patchproof.bak"

    original.write_text("requests==2.19.0\n", encoding="utf-8")
    backup.write_text("existing backup\n", encoding="utf-8")

    result = create_backup(original)

    assert result["status"] == "error"
    assert backup.read_text(encoding="utf-8") == "existing backup\n"


# PATCH APPLICATION TESTS

def test_rejects_application_without_approval(tmp_path):
    original = tmp_path / "requirements.txt"

    with original.open("w", encoding="utf-8", newline="") as file:
        file.write("requests==2.19.0\n")

    patch = generate_patch(
        "requests==2.19.0\n",
        "requests",
        "2.19.0",
        "2.33.0"
    )

    result = apply_patch(original, patch, approved=False)

    assert result["status"] == "rejected"

    with original.open("r", encoding="utf-8", newline="") as file:
        assert file.read() == "requests==2.19.0\n"


def test_rejects_file_changed_after_preview(tmp_path):
    original = tmp_path / "requirements.txt"

    with original.open("w", encoding="utf-8", newline="") as file:
        file.write("requests==2.19.0\n")

    patch = generate_patch(
        "requests==2.19.0\n",
        "requests",
        "2.19.0",
        "2.33.0"
    )

    with original.open("w", encoding="utf-8", newline="") as file:
        file.write("requests==2.20.0\n")

    result = apply_patch(original, patch, approved=True)

    assert result["status"] == "error"
    assert "changed after preview" in result["error"]

    with original.open("r", encoding="utf-8", newline="") as file:
        assert file.read() == "requests==2.20.0\n"


def test_applies_approved_patch_and_creates_backup(tmp_path):
    original = tmp_path / "requirements.txt"

    original_content = "requests==2.19.0\n"
    updated_content = "requests==2.33.0\n"

    with original.open("w", encoding="utf-8", newline="") as file:
        file.write(original_content)

    patch = generate_patch(
        original_content,
        "requests",
        "2.19.0",
        "2.33.0"
    )

    result = apply_patch(original, patch, approved=True)

    backup = tmp_path / "requirements.txt.patchproof.bak"

    assert result["status"] == "success"
    assert result["verified"] is True

    with original.open("r", encoding="utf-8", newline="") as file:
        assert file.read() == updated_content

    with backup.open("r", encoding="utf-8", newline="") as file:
        assert file.read() == original_content


def test_preserves_windows_line_endings_during_application(tmp_path):
    original_content = "requests==2.19.0\r\nflask==2.2.0\r\n"
    updated_content = "requests==2.33.0\r\nflask==2.2.0\r\n"

    original = tmp_path / "requirements.txt"

    with original.open("w", encoding="utf-8", newline="") as file:
        file.write(original_content)

    patch = generate_patch(
        original_content,
        "requests",
        "2.19.0",
        "2.33.0"
    )

    result = apply_patch(original, patch, approved=True)

    with original.open("r", encoding="utf-8", newline="") as file:
        actual_content = file.read()

    assert result["status"] == "success"
    assert actual_content == updated_content

from unittest.mock import patch
from pathlib import Path
from unittest.mock import patch

def test_restores_original_file_after_write_failure(tmp_path):
    original = tmp_path / "requirements.txt"
    original_content = "requests==2.19.0\n"

    with original.open("w", encoding="utf-8", newline="") as file:
        file.write(original_content)

    patch_result = generate_patch(
        original_content,
        "requests",
        "2.19.0",
        "2.33.0"
    )

    original_open = Path.open

    def failing_open(self, *args, **kwargs):
        if self == original and args and args[0] == "w":
            raise OSError("Simulated write failure")

        return original_open(self, *args, **kwargs)

    with patch.object(Path, "open", failing_open):
        result = apply_patch(original, patch_result, approved=True)

    assert result["status"] == "error"
    assert "Original restored" in result["error"]

    with original.open("r", encoding="utf-8", newline="") as file:
        assert file.read() == original_content

    backup = tmp_path / "requirements.txt.patchproof.bak"
    assert backup.exists()


def test_rejects_tampered_patch_preview(tmp_path):
    original = tmp_path / "requirements.txt"
    original_content = "requests==2.19.0\n"

    with original.open("w", encoding="utf-8", newline="") as file:
        file.write(original_content)

    patch_result = generate_patch(
        original_content,
        "requests",
        "2.19.0",
        "2.33.0"
    )

    # Simulate unauthorized modification of the preview.
    patch_result["updated_content"] = (
        "requests==2.33.0\nmalicious-package==1.0.0\n"
    )

    result = apply_patch(
        original,
        patch_result,
        approved=True
    )

    assert result["status"] == "error"

    with original.open("r", encoding="utf-8", newline="") as file:
        assert file.read() == original_content
