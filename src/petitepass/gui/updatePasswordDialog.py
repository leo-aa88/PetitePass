from PyQt5.QtWidgets import QDialog, QFormLayout, QLabel, QLineEdit, QMessageBox, QPushButton

from petitepass.core.vault import VAULT, CredentialNotFoundError, VaultError


class UpdatePasswordDialog(QDialog):
    def __init__(self, parent=None, name=None, username=None):
        super().__init__(parent)
        self._editing_row = name is not None
        self.initUI()
        self.setWindowTitle("Update password entry")
        if self._editing_row:
            self.nameField.setText(name)
            self.nameField.setReadOnly(True)  # editing a specific row
            self.usernameField.setText(username or "")
        elif username:
            self.usernameField.setText(username)

    def initUI(self):
        layout = QFormLayout(self)
        self.nameField = QLineEdit(self)
        self.usernameField = QLineEdit(self)
        self.passwordField = QLineEdit(self)
        self.passwordField.setEchoMode(QLineEdit.Password)
        layout.addRow(QLabel("Name:"), self.nameField)
        layout.addRow(QLabel("Username:"), self.usernameField)
        layout.addRow(QLabel("Password:"), self.passwordField)
        self.buttons = QPushButton("Update", self)
        self.buttons.clicked.connect(self.updatePassword)
        layout.addWidget(self.buttons)

    def updatePassword(self):
        username_text = self.usernameField.text()
        # In row-edit mode the username field is pre-filled with the current
        # value, so clearing it explicitly clears the stored username. In
        # lookup-by-name mode the field starts blank, so leaving it blank
        # preserves the existing username.
        username = username_text if self._editing_row else (username_text or None)
        password = self.passwordField.text() or None
        try:
            updated = VAULT.update(self.nameField.text(), username, password)
        except CredentialNotFoundError:
            QMessageBox.warning(
                self, "Error",
                "The name does not exist! Please type an existing name.")
            return
        except VaultError as exc:
            QMessageBox.warning(self, "Error", str(exc))
            return

        if not updated:
            QMessageBox.information(self, "No changes", "No changes were made.")
            return

        QMessageBox.information(
            self, "Success", "Password record updated successfully!")
        self.accept()
