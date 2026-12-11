"""Headless end-to-end smoke test driving the real GUI classes offscreen.

Run with: QT_QPA_PLATFORM=offscreen python tests/smoke_gui.py
Uses a temporary HOME so the real vault is never touched.
"""
import os
import sys
import tempfile

# Redirect both the data dir and the home dir on every platform *before*
# importing anything that computes the vault path, so the smoke test never
# touches (or migrates + deletes) the real vault. The new data dir comes from
# XDG_DATA_HOME/HOME (Unix) or WIN_PD_OVERRIDE_LOCAL_APPDATA (Windows); the
# legacy dir comes from Path.home(), which reads HOME on Unix but USERPROFILE
# on Windows.
_TMP = tempfile.mkdtemp()
_DATA = os.path.join(_TMP, "data")
os.environ["HOME"] = _TMP
os.environ["USERPROFILE"] = _TMP
os.environ["XDG_DATA_HOME"] = _DATA
os.environ["WIN_PD_OVERRIDE_LOCAL_APPDATA"] = _DATA
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from PyQt5.QtWidgets import QApplication, QMessageBox  # noqa: E402

# Stub modal dialogs so slots don't block waiting for a human.
_info_messages = []


def _stub_info(parent, title, text, *a, **k):
    _info_messages.append((title, text))
    return QMessageBox.Ok


QMessageBox.information = staticmethod(_stub_info)
QMessageBox.warning = staticmethod(lambda *a, **k: QMessageBox.Ok)
QMessageBox.critical = staticmethod(lambda *a, **k: QMessageBox.Ok)
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.Yes)

from petitepass.core.database import Password  # noqa: E402
from petitepass.core.vault import VAULT, VaultAuthError  # noqa: E402
from petitepass.gui.createPasswordDialog import CreatePasswordDialog  # noqa: E402
from petitepass.gui.deletePasswordDialog import DeletePasswordDialog  # noqa: E402
from petitepass.gui.mainWindow import MainWindow  # noqa: E402
from petitepass.gui.modifyMasterPasswordDialog import ModifyMasterPasswordDialog  # noqa: E402
from petitepass.gui.passwordDialog import PasswordDialog  # noqa: E402
from petitepass.gui.updatePasswordDialog import UpdatePasswordDialog  # noqa: E402

MASTER = "correct horse battery staple 7"
NEW_MASTER = "an even longer new passphrase 42"
checks = []


def check(label, ok):
    checks.append((label, ok))
    print(("PASS" if ok else "FAIL"), label)


app = QApplication(sys.argv)

# 0. Constructing AuthDialog must have NO side effects: no vault is created and
#    nothing is opened just by building the widget (first-run must be driven
#    from showEvent, not __init__).
from petitepass.gui.authDialog import AuthDialog  # noqa: E402

_auth = AuthDialog()
check("AuthDialog.__init__ does not create a vault", not VAULT.exists())
check("AuthDialog.__init__ does not open a vault", not VAULT.is_open)
_auth.deleteLater()

# 1. Create the vault through the real dialog slot.
cpd = CreatePasswordDialog()
cpd.passwordField.setText(MASTER)
cpd.confirmPasswordField.setText(MASTER)
cpd.createPassword()
check("vault created by CreatePasswordDialog", VAULT.exists() and VAULT.is_open)
check("CreatePasswordDialog clears master fields on success",
      cpd.passwordField.text() == "" and cpd.confirmPasswordField.text() == "")

# 1b. Successful unlock also drops the widget-held master copy.
VAULT.close()
_login = AuthDialog()
_login.passwordField.setText(MASTER)
_login.handleLogin()
check("AuthDialog clears master field on successful unlock",
      _login.passwordField.text() == "")
check("AuthDialog successful unlock leaves vault open", VAULT.is_open)
_login.deleteLater()

# 2. Main window with an empty vault.
win = MainWindow()
check("empty table populates", win.table.rowCount() == 0)

# 3. Add a credential via the real dialog slot.
pd = PasswordDialog(win)
pd.nameField.setText("github")
pd.usernameField.setText("me@example.com")
pd.passwordField.setText("s3cr'et\"\\pw")
pd.savePassword()
win.populatePasswordTable()
check("row added and shown", win.table.rowCount() == 1)
check("password masked by default", win.table.item(0, 2).text() == "\u2022" * 8)

# 4. Duplicate name rejected by the DB constraint (no crash).
pd2 = PasswordDialog(win)
pd2.nameField.setText("github")
pd2.passwordField.setText("other")
pd2.savePassword()
check("duplicate name rejected", Password.select().count() == 1)

# 5. Copy -> clipboard holds the secret; clearing only wipes our own value.
win.copyToClipboard("github")
check("clipboard holds secret", app.clipboard().text() == "s3cr'et\"\\pw")
app.clipboard().setText("user typed something else")
win.clear_clipboard()
check("clear does NOT wipe user's newer clipboard",
      app.clipboard().text() == "user typed something else")
win.copyToClipboard("github")
win.clear_clipboard()
check("clear wipes our secret when still present", app.clipboard().text() == "")

# 6. Show/hide toggles plaintext then re-masks.
win.togglePasswordVisibility(0, "github")
check("show reveals plaintext", win.table.item(0, 2).text() == "s3cr'et\"\\pw")
win.togglePasswordVisibility(0, "github")
check("hide re-masks", win.table.item(0, 2).text() == "\u2022" * 8)

# 6b. Search / filter.
win.searchField.setText("git")
check("filter keeps a matching row visible", not win.table.isRowHidden(0))
win.searchField.setText("zzzz-no-match")
check("filter hides a non-matching row", win.table.isRowHidden(0))
win.searchField.setText("")

# 6c. Copy username (not a secret; goes straight to the clipboard).
win.copyUsernameToClipboard("me@example.com")
check("copy-username puts username on clipboard",
      app.clipboard().text() == "me@example.com")

# 6d. Encrypted backup via the GUI slot (file dialog stubbed).
from PyQt5.QtWidgets import QFileDialog, QInputDialog  # noqa: E402

_backup = os.path.join(_TMP, "smoke-backup.db")
QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (_backup, ""))
win.backupVault()
check("backup file was written", os.path.exists(_backup))

# 6e. Diverge, then restore from that backup (open + master-prompt stubbed).
_pd = PasswordDialog(win)
_pd.nameField.setText("gitlab")
_pd.passwordField.setText("temp-secret")
_pd.savePassword()
check("second entry added before restore",
      {c.name for c in VAULT.list_credentials()} == {"github", "gitlab"})

QFileDialog.getOpenFileName = staticmethod(lambda *a, **k: (_backup, ""))
QInputDialog.getText = staticmethod(lambda *a, **k: (MASTER, True))
win.restoreVault()
check("restore reverts vault to backup contents",
      {c.name for c in VAULT.list_credentials()} == {"github"})

# 7. Rekey through the real dialog slot, then reopen with the new master.
mm = ModifyMasterPasswordDialog(win)
mm.currentPasswordField.setText(MASTER)
mm.passwordField.setText(NEW_MASTER)
mm.confirmPasswordField.setText(NEW_MASTER)
mm.modifyMasterPassword()
check("ModifyMasterPasswordDialog clears master fields on success",
      mm.currentPasswordField.text() == ""
      and mm.passwordField.text() == ""
      and mm.confirmPasswordField.text() == "")
VAULT.close()
try:
    VAULT.open(MASTER)
    check("old master rejected after rekey", False)
except VaultAuthError:
    check("old master rejected after rekey", True)
VAULT.open(NEW_MASTER)
check("new master opens; data survived",
      Password.get(Password.name == "github").password == "s3cr'et\"\\pw")

# 7b. UpdatePasswordDialog: unchanged submit is not reported as success;
#     clearing username in row-edit mode clears it; blank username in
#     lookup-by-name mode preserves the existing username.
_info_messages.clear()
ud_noop = UpdatePasswordDialog(win, name="github", username="me@example.com")
ud_noop.updatePassword()
check("unchanged UpdatePasswordDialog does not report success",
      all(title != "Success" for title, _ in _info_messages)
      and VAULT.list_credentials()[0].updated == "")

_info_messages.clear()
ud_clear = UpdatePasswordDialog(win, name="github", username="me@example.com")
ud_clear.usernameField.setText("")
ud_clear.updatePassword()
check("row-edit UpdatePasswordDialog clears username and preserves password",
      any(title == "Success" for title, _ in _info_messages)
      and VAULT.list_credentials()[0].username == ""
      and VAULT.get_password("github") == "s3cr'et\"\\pw")

# Re-set username, then update password via context-menu mode with blank username.
ud_set = UpdatePasswordDialog(win, name="github", username="")
ud_set.usernameField.setText("me@example.com")
ud_set.updatePassword()
ud_lookup = UpdatePasswordDialog(win)
ud_lookup.nameField.setText("github")
ud_lookup.passwordField.setText("updated-secret")
ud_lookup.updatePassword()
check("lookup-mode UpdatePasswordDialog with blank username keeps username",
      VAULT.list_credentials()[0].username == "me@example.com"
      and VAULT.get_password("github") == "updated-secret")

# 8. Delete (auto-confirmed) removes the row.
dd = DeletePasswordDialog(win)
dd.nameField.setText("github")
dd.deletePassword()
check("delete removes record", Password.select().count() == 0)

# 9. Auto-lock must emit `locked` AND actually close the vault (no modal open).
_locked = {"v": False}
win.locked.connect(lambda: _locked.__setitem__("v", True))
win._on_inactivity()
check("auto-lock emits locked signal", _locked["v"])
check("auto-lock actually closes the vault", not VAULT.is_open)

failed = [label for label, ok in checks if not ok]
print(f"\n{len(checks) - len(failed)}/{len(checks)} checks passed")
sys.exit(1 if failed else 0)
