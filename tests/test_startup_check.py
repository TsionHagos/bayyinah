import sys

import startup_check


def test_installed_environment_has_everything():
    assert startup_check.missing_modules() == []


def test_missing_library_is_named_with_the_python_in_use(monkeypatch):
    monkeypatch.setattr(startup_check, "REQUIRED_MODULES", {"not_a_real_module_xyz": "not-a-real-package"})
    missing = startup_check.missing_modules()
    assert missing == ["not-a-real-package"]
    message = startup_check.setup_message(missing)
    assert "not-a-real-package" in message and sys.executable in message and "launcher" in message
