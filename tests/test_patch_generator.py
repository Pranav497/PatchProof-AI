
from src.patch_generator import generate_patch


def test_generate_patch_updates_only_selected_dependency():
    original = (
        "requests==2.19.0\n"
        "flask==2.2.0\n"
        "numpy==1.26.0\n"
    )

    result = generate_patch(
        original_content=original,
        package_name="requests",
        expected_version="2.19.0",
        recommended_version="2.33.0"
    )

    assert result["status"] == "success"

    assert result["updated_content"] == (
        "requests==2.33.0\n"
        "flask==2.2.0\n"
        "numpy==1.26.0\n"
    )

    assert result["original_content"] == original
    assert "requests==2.19.0" in result["diff"]
    assert "requests==2.33.0" in result["diff"]

def test_rejects_incorrect_installed_version():
    original = "requests==2.19.0\n"

    result = generate_patch(
        original,
        "requests",
        "2.20.0",
        "2.33.0"
    )

    assert result["status"] == "error"
    assert "Expected exactly" in result["error"]


def test_rejects_missing_package():
    original = "flask==2.2.0\n"

    result = generate_patch(
        original,
        "requests",
        "2.19.0",
        "2.33.0"
    )

    assert result["status"] == "error"
    assert "was not found" in result["error"]


def test_rejects_duplicate_dependencies():
    original = (
        "requests==2.19.0\n"
        "requests==2.20.0\n"
    )

    result = generate_patch(
        original,
        "requests",
        "2.19.0",
        "2.33.0"
    )

    assert result["status"] == "error"
    assert "Multiple matching" in result["error"]
def test_rejects_invalid_recommended_version():
    result = generate_patch(
        "requests==2.19.0\n",
        "requests",
        "2.19.0",
        "not-a-version"
    )

    assert result["status"] == "error"
    assert "Invalid dependency version" in result["error"]


def test_rejects_downgrade():
    result = generate_patch(
        "requests==2.19.0\n",
        "requests",
        "2.19.0",
        "2.18.0"
    )

    assert result["status"] == "error"
    assert "must be newer" in result["error"]

def test_preserves_extras_markers_and_inline_comments():
    original = (
        'requests[socks]==2.19.0 ; python_version >= "3.10" '
        '# security update\n'
    )

    result = generate_patch(
        original,
        "requests",
        "2.19.0",
        "2.33.0"
    )

    assert result["status"] == "success"

    assert (
        result["updated_content"]
        ==
        'requests[socks]==2.33.0 ; python_version >= "3.10" '
        '# security update\n'
    )

def test_matches_normalized_package_names():
    original = "my_package==1.0.0\n"

    result = generate_patch(
        original,
        "my-package",
        "1.0.0",
        "1.1.0"
    )

    assert result["status"] == "success"
    assert result["updated_content"] == "my_package==1.1.0\n"

def test_preserves_windows_line_endings():
    original = (
        "requests==2.19.0\r\n"
        "flask==2.2.0\r\n"
    )

    result = generate_patch(
        original,
        "requests",
        "2.19.0",
        "2.33.0"
    )

    assert result["status"] == "success"
    assert result["updated_content"] == (
        "requests==2.33.0\r\n"
        "flask==2.2.0\r\n"
    )
