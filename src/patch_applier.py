
from pathlib import Path
import shutil


def create_backup(file_path):
    """
    Create a backup before modifying the original file.
    Returns the backup path or an error.
    """

    original_path = Path(file_path)

    if not original_path.exists():
        return {
            "status": "error",
            "error": "Original file does not exist."
        }

    if not original_path.is_file():
        return {
            "status": "error",
            "error": "Provided path is not a file."
        }

    backup_path = original_path.with_name(
        original_path.name + ".patchproof.bak"
    )

    if backup_path.exists():
        return {
            "status": "error",
            "error": "Backup file already exists. Refusing to overwrite it."
        }

    try:
        shutil.copy2(original_path, backup_path)

        return {
            "status": "success",
            "backup_path": str(backup_path)
        }

    except OSError as error:
        return {
            "status": "error",
            "error": f"Backup creation failed: {error}"
        }

def apply_patch(file_path, patch_result, approved=False):
    """
    Apply a previously generated patch after explicit approval.
    Creates a backup before modifying the original file.
    """

    if approved is not True:
        return {
            "status": "rejected",
            "error": "Human approval is required."
        }

    if not isinstance(patch_result, dict):
        return {
            "status": "error",
            "error": "Invalid patch result."
        }

    if patch_result.get("status") != "success":
        return {
            "status": "error",
            "error": "Only successful patch previews can be applied."
        }

    original_content = patch_result.get("original_content")
    updated_content = patch_result.get("updated_content")

    if not isinstance(original_content, str) or not isinstance(
        updated_content, str
    ):
        return {
            "status": "error",
            "error": "Patch content is invalid."
        }

    if original_content == updated_content:
        return {
            "status": "error",
            "error": "Patch does not contain any changes."
        }

    path = Path(file_path)

    if not path.is_file():
        return {
            "status": "error",
            "error": "Original file does not exist."
        }

    try:
        with path.open("r", encoding="utf-8", newline="") as file:
            current_content = file.read()

        if current_content != original_content:
            return {
                "status": "error",
                "error": "File changed after preview. Generate a new patch."
            }

        backup_result = create_backup(path)

        if backup_result["status"] != "success":
            return backup_result

        try:
            with path.open("w", encoding="utf-8", newline="") as file:
                file.write(updated_content)

            with path.open("r", encoding="utf-8", newline="") as file:
               verified_content = file.read()

            if verified_content != updated_content:
                raise OSError("Post-write verification failed.")

        except OSError as error:
            try:
                shutil.copy2(
                    backup_result["backup_path"],
                    path
                )
            except OSError as restore_error:
                return {
                    "status": "error",
                    "error": (
                        f"Patch application failed: {error}. "
                        f"Backup restoration also failed: {restore_error}. "
                        f"Backup retained at {backup_result['backup_path']}."
                    )
                }

            return {
                "status": "error",
                "error": f"Patch application failed: {error}. Original restored."
            }

        return {
            "status": "success",
            "backup_path": backup_result["backup_path"],
            "verified": True,
            "message": "Approved patch applied and verified."
        }

    except OSError as error:
        return {
            "status": "error",
            "error": f"File operation failed: {error}"
        }
