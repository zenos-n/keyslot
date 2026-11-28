from __future__ import annotations
from .i18n import mark as _mark, ntrf as _ntrf, tr as _tr, trf as _trf

from collections import Counter
from pathlib import Path
from types import SimpleNamespace
import sys

import gi
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk

from . import APP_ID, ICON_NAME, VERSION
from .backend import VaultError, ordered_entries
from .core_backend import Vault, EngineError
from .session import SessionJobs
from .file_changes import FileChanges
from . import database_views, passkey_views, ssh_views, autotype_views, keeshare_views, appearance, url_views, history_views, totp_views, reference_views, generator_views

INTERFACE = "com.neg_zero.keyslot.Vault1"
OBJECT_PATH = "/com/neg_zero/keyslot/Vault1"
DBUS_XML = f'''<node><interface name="{INTERFACE}">
  <method name="Show"/><method name="Lock"/><method name="Quit"/><method name="AutoType"/>
  <method name="GetConfigurationProfile"><arg name="profile" type="s" direction="out"/></method>
  <property name="Locked" type="b" access="read"/>
  <property name="Busy" type="b" access="read"/>
  <property name="Background" type="b" access="read"/>
</interface></node>'''


def button(icon, tooltip, callback, css=None):
    b = Gtk.Button(icon_name=icon, tooltip_text=tooltip, valign=Gtk.Align.CENTER)
    b.connect("clicked", lambda *_: callback())
    if css:
        b.add_css_class(css)
    return b


def margins(widget, size=18):
    for edge in ("top", "bottom", "start", "end"):
        getattr(widget, "set_margin_" + edge)(size)
    return widget


def scroll(widget, natural=False):
    return Gtk.ScrolledWindow(child=widget, hscrollbar_policy=Gtk.PolicyType.NEVER,
                              vexpand=True, propagate_natural_height=natural,
                              max_content_height=640 if natural else -1)


def clear(box):
    while box.get_first_child():
        box.remove(box.get_first_child())


def clear_dialog_fields(dialog):
    # shortcut: these dialogs save explicitly; register dedicated clearers before adding live-bound preferences.
    if clearer := getattr(dialog, "_clear_sensitive_fields", None):
        clearer()
    widgets = [dialog]
    while widgets:
        widget = widgets.pop()
        child = widget.get_first_child()
        while child:
            widgets.append(child)
            child = child.get_next_sibling()
        if isinstance(widget, Gtk.Editable):
            if widget.find_property("enable-undo"):
                widget.set_property("enable-undo", False)
            widget.set_text("")
        elif isinstance(widget, Gtk.TextView):
            buffer = widget.get_buffer()
            buffer.set_enable_undo(False)
            buffer.set_text("")
        elif isinstance(widget, Gtk.Label):
            widget.set_label("")


def group_labels(groups):
    counts = Counter(g.path for g in groups)
    return [g.path + (f" · {g.uuid[:8]}" if counts[g.path] > 1 else "")
            for g in groups]


class VaultSession:
    def __init__(self, application, vault=None, host_window=None):
        self.application = application
        self.host_window = host_window
        self.needs_attention = False
        self.vault = vault or Vault()
        self.vault.auto_save = application.startup.auto_save
        self.vault.auto_save_on_exit = application.startup.auto_save_on_exit
        self.vault.auto_save_non_data = application.startup.auto_save_non_data
        self.vault.save_settings = application.startup
        self.expiry_checked_paths = set()
        self.vault.backup_before_save = application.startup.backup_before_save
        self.vault.backup_path_pattern = application.startup.backup_path_pattern
        self.vault.backup_settings = application.startup
        self.requested_path = None
        self.pending_unlock = None
        self.unlock_prompt = None
        self.pending_errors = []
        self.view_epoch = 0
        self.dialogs = []
        self.file_requests = set()
        self.credential_request = None
        self.quick_blob = None
        self.quick_path = None
        self.quick_attempts = 0
        self.recovery_origin = None
        self.window = None
        self.icons = appearance.IconCache(self)
        self.jobs = SessionJobs(self.vault, GLib.idle_add, self._changed, self._clear, self.error)
        if host_window:
            application.clipboards.watch(host_window.get_display())
        from .window_behavior import WindowBehavior
        self.windows = WindowBehavior(self)
        self.files = FileChanges(self)
        self.urls = url_views.UrlController(self)
        self.totp = totp_views.TotpController(self)
        from .privacy_views import Previews
        self.previews = Previews(self)
        from .autotype_fields import FieldInfo
        def fields_changed():
            if self.window:
                application.shortcuts.refresh_state()
                if status := getattr(self.window, "type_status", None):
                    status.set_label(self.type_fields.error)
                    status.set_visible(bool(self.type_fields.error))
        self.type_fields = FieldInfo(fields_changed)
        self.window = DatabaseView(self)

    @property
    def busy(self):
        return self.jobs.busy and self.jobs.interactive

    @property
    def epoch(self):
        return self.jobs.epoch

    @property
    def active(self):
        return self.application.active_session is self and self.host_window.get_visible()

    @property
    def path(self):
        return self.requested_path or self.vault.path

    def touch(self, *_):
        self.application.touch()

    def emit_state(self):
        self.application.update_session(self)

    def _changed(self):
        monitor = getattr(self.application, "desktop_lock", None)
        if monitor and monitor.blocked and (self.vault.unlocked or self.busy):
            self.jobs.lock()
            return
        self.files.sync()
        if self.window:
            self.window.set_busy(self.busy)
        self.emit_state()

    def _clear(self):
        self.application.portal_connections.invalidate()
        if pending := self.application.autotype_unlock:
            pending.cancel_for(self, locking=True)
        if self.application.autotype_flow:
            self.application.autotype_flow.cancel_for(self, locking=True)
        self.application.autotype_recent.clear(self)
        self.type_fields.clear()
        self.windows.cancel()
        self.pending_unlock = None
        if self.window:
            self.window.show_locked()
        self.files.stop()
        self.totp.clear()
        self.previews.clear()
        self.urls.clear()
        self.icons.cancel_downloads()
        self.icons.clear()
        if self.credential_request:
            self.credential_request.cancel()
            self.credential_request = None
        self.view_epoch += 1
        self.cancel_file_requests()
        self.clear_clipboard()
        self.close_dialogs()
        if self.window:
            self.window.set_busy(False)

    def run_job(self, job, done=None, failed=None):
        self.touch()
        return self.jobs.run(job, done, failed)

    def run_keyring_job(self, operation, done=None, failed=None):
        if self.busy:
            return False
        request = Gio.Cancellable()
        self.credential_request = request
        def perform():
            try:
                return operation(request)
            except GLib.Error as exc:
                raise VaultError("The GNOME login keyring operation failed. Unlock its login keyring in Passwords and Keys and try again.") from exc
        return self.run_job(perform, done, failed)

    def remember_unlocked(self, credentials):
        settings = self.application.startup
        storage = getattr(settings, "storage", None)
        if not settings.remember and not storage:
            return
        path = self.vault.path
        def remember(request):
            if settings.login:
                self.application.login_keyring().store(path, credentials, request)
            request.set_error_if_cancelled()
            if storage:
                storage.remember_components(path, credentials["keyfile"], credentials["yubikey"])
            settings.opened(path)
        self.run_keyring_job(remember)

    def unlock_at_login(self, path):
        if pending := self.application.autotype_unlock:
            pending.cancel_for(self)
        if self.vault.unlocked or self.busy:
            return
        self.pending_unlock = None
        self.dismiss_unlock_prompt()
        self.window.show_locked()
        def unlock(request):
            credentials = self.application.login_keyring().lookup(path, request)
            request.set_error_if_cancelled()
            return self.vault.unlock(path, **credentials)
        self.run_keyring_job(unlock, self.show_unlocked)

    def show_unlocked(self, snapshot, resume=None):
        if resume and not resume.valid():
            self.lock()
            return
        if resume is None and (pending := self.application.autotype_unlock):
            if pending.owner() is self:
                pending.cancel(lock=False)
        self.window.show_vault(snapshot)
        if self.vault.unlocked and snapshot is self.vault.snapshot and self.window.snapshot is snapshot:
            if resume:
                resume.finished(snapshot)
            else:
                self.windows.unlocked()
                path = str(self.vault.path)
                if path not in self.expiry_checked_paths:
                    self.expiry_checked_paths.add(path)
                    if self.application.startup.show_expiry_warning:
                        self.window.search_tools.show_expiry(self.application.startup.expiry_warning_days)

    def lock(self):
        self.jobs.lock()

    def request_lock(self):
        from .saving import before_close
        before_close(self, self.lock)

    def save(self, done=None, failed=None):
        if not self.vault.unlocked or self.busy:
            return False
        if done is None and (self.dialogs or self.file_requests):
            self.toast(_tr("Finish the current dialog before saving the vault"))
            return False
        def saved(snapshot):
            self.window.show_vault(snapshot)
            self.files.refreshed()
            self.emit_state()
            if done:
                done()
            else:
                self.toast(_tr("Vault saved"))
        return self.run_job(self.vault.save, saved, failed)

    def save_as(self):
        from .saving import save_as
        save_as(self)

    def shutdown(self):
        self.type_fields.close()
        self.windows.close()
        self.previews.close()
        self.files.stop()
        self.totp.clear()
        self.urls.clear()
        self.quick_blob = None
        self.jobs.close()
        self.vault.forget_system_auth()
        self.icons.close()

    def deactivate(self):
        if pending := self.application.autotype_unlock:
            pending.cancel_for(self)
        if self.application.autotype_flow:
            self.application.autotype_flow.cancel_for(self)
        self.type_fields.clear()
        self.windows.cancel()
        self.totp.clear()
        self.view_epoch += 1
        self.cancel_file_requests()
        self.clear_clipboard()
        self.close_dialogs()

    def activate(self):
        if not self.active or self.jobs.closed:
            return
        self.needs_attention = False
        if self.pending_unlock:
            if self.busy:
                return
            path, create, options, *key = self.pending_unlock
            self.pending_unlock = None
            if self.vault.unlocked and not create and not options and Path(path).resolve() == self.vault.path:
                return
            self._unlock_dialog(path, create, options, keyfile=key[0] if key else None)
        elif self.pending_errors:
            self.error(self.pending_errors.pop(0))

    def close_dialogs(self):
        for dialog in list(self.dialogs):
            # Clear before the closing animation, including editable undo history.
            clear_dialog_fields(dialog)
            dialog.force_close()
        self.dialogs.clear()

    def dismiss_unlock_prompt(self):
        dialog, self.unlock_prompt = self.unlock_prompt, None
        if dialog is not None:
            clear_dialog_fields(dialog)
            dialog.force_close()

    def present_unlock_prompt(self, dialog):
        self.dismiss_unlock_prompt()
        self.unlock_prompt = dialog
        def closed(*_):
            if self.unlock_prompt is dialog:
                self.unlock_prompt = None
        dialog.connect("closed", closed)
        if not self.present_dialog(dialog):
            self.unlock_prompt = None

    def present_dialog(self, dialog):
        epoch = self.epoch
        if (pending := self.application.autotype_unlock) and pending.dialog is not dialog:
            owner = pending.owner()
            pending.cancel(lock=bool(owner and (owner.vault.unlocked or owner.busy)))
        if self.application.autotype_flow and self.application.autotype_flow.dialog is not dialog:
            self.application.autotype_flow.cancel(lock=True)
        if not self.active or self.jobs.closed or self.epoch != epoch:
            clear_dialog_fields(dialog)
            return False
        self.windows.cancel()
        self.dialogs.append(dialog)
        dialog.connect("closed", lambda d: self.dialogs.remove(d) if d in self.dialogs else None)
        dialog.connect("closed", lambda *_: self.files.resume())
        dialog.connect("closed", lambda *_: self.application.shortcuts.refresh_state())
        dialog.connect("closed", lambda *_: self.windows.finish_unlock())
        dialog.present(self.host_window)
        self.application.shortcuts.refresh_state()
        return True

    def error(self, message):
        if pending := self.application.autotype_unlock:
            pending.cancel()
        if not self.active:
            self.pending_errors.append(message)
            self.needs_attention = True
            self.emit_state()
            return
        dialog = Adw.AlertDialog(heading=_tr("Could Not Complete Operation"), body=_tr(message))
        dialog.add_response("close", _tr("Close"))
        self.present_dialog(dialog)

    def toast(self, message):
        self.window.toasts.add_toast(Adw.Toast(title=message))

    def copy(self, value, done=None):
        if not self.active or self.jobs.closed:
            return False
        def copied(success):
            if not self.active or self.jobs.closed:
                return
            if success:
                seconds = self.application.startup.clipboard_seconds
                self.toast(_ntrf('Copied · clipboard clears in {count} second', 'Copied · clipboard clears in {count} seconds', seconds) if seconds else _tr("Copied"))
            else:
                self.toast(_tr("Could not copy to the clipboard"))
            if done:
                done(success)
        return self.application.clipboards.copy(self, value, copied)

    def clear_clipboard(self):
        self.application.clipboards.clear(self)
        return GLib.SOURCE_REMOVE

    def copy_entry(self, value):
        self.copy(value, lambda success: self.windows.copied() if success else None)

    def choose_file(self, callback, save=False, name=None, kdbx=False, folder=False):
        if not self.active or self.jobs.closed:
            return
        self.windows.cancel()
        epoch, view_epoch = self.epoch, self.view_epoch
        cancellable = Gio.Cancellable()
        self.file_requests.add(cancellable)
        self.application.shortcuts.refresh_state()
        chooser = Gtk.FileDialog(title=_tr("Select Folder") if folder else _tr("Save File") if save else _tr("Open File"))
        if name:
            chooser.set_initial_name(name)
        if kdbx:
            file_filter = Gtk.FileFilter(name="KeePass Databases")
            file_filter.add_pattern("*.kdbx")
            filters = Gio.ListStore.new(Gtk.FileFilter)
            filters.append(file_filter)
            chooser.set_filters(filters)

        def selected(dialog, result):
            try:
                file = dialog.select_folder_finish(result) if folder else dialog.save_finish(result) if save else dialog.open_finish(result)
                if epoch == self.epoch and view_epoch == self.view_epoch and not self.jobs.closed and file and file.get_path():
                    callback(file.get_path())
            except GLib.Error:
                pass
            finally:
                self.file_requests.discard(cancellable)
                self.application.shortcuts.refresh_state()
                if hasattr(self, "files"):
                    self.files.resume()
        (chooser.select_folder if folder else chooser.save if save else chooser.open)(self.host_window, cancellable, selected)

    def cancel_file_requests(self):
        for request in list(self.file_requests):
            request.cancel()
        self.file_requests.clear()

    def choose_database(self):
        if self.busy:
            return
        self.choose_file(self.unlock_dialog, kdbx=True)

    def new_database(self):
        if self.busy:
            return
        self.choose_file(lambda p: self.unlock_dialog(p, create=True), save=True,
                         name="Passwords.kdbx", kdbx=True)

    def unlock_dialog(self, path, create=False, import_options=None):
        self.application.open_database(path, create, import_options, preferred=self)

    def _unlock_dialog(self, path, create=False, import_options=None, use_quick=True, keyfile=None, reopen=False,
                       merge=False, discard=False, recovery_checked=False, review=None, resume=None):
        if resume and not resume.valid():
            return
        if self.busy:
            return
        if (not reopen and not create and not import_options and self.vault.unlocked
                and Path(path).resolve() == self.vault.path):
            self.pending_unlock = None
            self.dismiss_unlock_prompt()
            return
        if not reopen and not create and not import_options and not recovery_checked:
            from .saving import offer_recovery
            if offer_recovery(self, path, lambda: self._unlock_dialog(path, use_quick=use_quick, keyfile=keyfile, recovery_checked=True,
                resume=resume if resume and resume.valid() else None)):
                return
        if not reopen and use_quick and not keyfile and not create and not import_options and self.vault.has_system_auth(path):
            from .auth_views import unlock
            return unlock(self, path, allow_recovery=recovery_checked, resume=resume)
        if not reopen and use_quick and not keyfile and not create and not import_options and self.quick_blob and Path(path).resolve() == self.quick_path:
            return self._quick_unlock_dialog(path, allow_recovery=recovery_checked, resume=resume)
        components = {"keyfile": "", "yubikey": ""}
        storage = getattr(self.application.startup, "storage", None)
        if storage and not create and not import_options:
            try:
                components = storage.key_components(path)
            except (OSError, ValueError, VaultError) as exc:
                self.toast(str(exc))
        keyfile = components["keyfile"] if keyfile is None else keyfile
        if not reopen:
            if resume:
                if not resume.reset():
                    return
            else:
                self.lock()
        dialog = Adw.Dialog(title=_tr("Unlock Changed Vault") if reopen else _tr("Import Database") if import_options else _tr("New Database") if create else _tr("Unlock Database"), content_width=440)
        toolbar = Adw.ToolbarView()
        toolbar.add_top_bar(Adw.HeaderBar())
        box = margins(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18), 24)
        box.append(Gtk.Image(icon_name="changes-prevent-symbolic", pixel_size=64))
        box.append(Gtk.Label(label=Path(path).name, css_classes=["title-2"], wrap=True))
        if resume:
            resume.add_vault_choice(dialog, box)
        if reopen:
            box.append(Gtk.Label(label=_tr("The vault changed elsewhere. Enter its current credential. Your previous data stays open until unlocking succeeds."), wrap=True))
        group = Adw.PreferencesGroup()
        password = Adw.PasswordEntryRow(title=_tr("Master Password"))
        group.add(password)
        repeat = Adw.PasswordEntryRow(title=_tr("Repeat Password")) if create else None
        if repeat:
            group.add(repeat)
        box.append(group)
        advanced = Adw.ExpanderRow(title=_tr("Additional Unlock Options"), expanded=bool(keyfile or components["yubikey"]))
        selected_key = [keyfile]
        keyfile = Adw.ActionRow(title=_tr("Key File"), subtitle=Path(keyfile).name if keyfile else _tr("None selected"))
        def set_key(p):
            selected_key[0] = p
            keyfile.set_subtitle(Path(p).name if p else _tr("None selected"))
        keyfile.add_suffix(button("document-open-symbolic", _tr('Choose Key File'), lambda: self.choose_file(set_key)))
        if create:
            def generate_keyfile():
                self.choose_file(lambda target: self.run_job(lambda: self.vault.generate_keyfile(target),
                                                            lambda _: set_key(target)), save=True, name="Passwords.keyx")
            keyfile.add_suffix(button("list-add-symbolic", _tr('Generate Key File'), generate_keyfile))
        keyfile.add_suffix(button("edit-clear-symbolic", _tr('Clear Key File'), lambda: set_key("")))
        advanced.add_row(keyfile)
        slot = Adw.EntryRow(title=_tr("Hardware Key Slot (1 or 2, optional :serial)"), text=components["yubikey"])
        no_password = Adw.SwitchRow(title=_tr("Key File / Hardware Key Only"))
        advanced.add_row(slot)
        advanced.add_row(no_password)
        def password_mode_changed(*_):
            password.set_sensitive(not no_password.get_active())
            if repeat:
                repeat.set_sensitive(not no_password.get_active())
        no_password.connect("notify::active", password_mode_changed)
        advanced_group = Adw.PreferencesGroup()
        advanced_group.add(advanced)
        box.append(advanced_group)
        action = Gtk.Button(label=_tr("Import Database") if import_options else _tr("Create Database") if create else _tr("Unlock"), css_classes=["suggested-action", "pill"])
        failure = Gtk.Label(wrap=True, css_classes=["error"], visible=False)
        box.append(failure)
        box.append(action)
        if reopen:
            def save_current():
                if not self.busy:
                    dialog.close()
                    database_views.save_copy(self)
            recovery = Gtk.Button(label=_tr("Save Current Data as a Copy…"))
            recovery.connect("clicked", lambda *_: save_current())
            box.append(recovery)
        seconds = self.application.startup.lock_seconds
        duration = (_ntrf("{count} minute", "{count} minutes", seconds // 60) if seconds % 60 == 0
                    else _ntrf("{count} second", "{count} seconds", seconds))
        lock_notice = _trf("Locks after {duration} of inactivity.", duration=duration) if seconds else _tr("Inactivity locking is disabled.")
        notice = Gtk.Label(label=_tr("Database contents stay on this computer.") + "\n" + lock_notice,
                           wrap=True, css_classes=["dim-label", "caption"])
        box.append(notice)

        def submit(*_):
            if self.busy or (resume and not resume.owns(dialog)):
                return
            secret = password.get_text()
            if repeat and not no_password.get_active() and secret != repeat.get_text():
                self.error(_tr("The master passwords do not match."))
                return
            key = selected_key[0]
            hardware, key_only = slot.get_text(), no_password.get_active()
            if key_only:
                secret = ""
            password.set_text("")
            if repeat:
                repeat.set_text("")
            if reopen:
                dialog.set_can_close(False)
                box.set_sensitive(False)
                failure.set_visible(False)
            else:
                if resume:
                    resume.release(dialog)
                dialog.close()
            operation = (lambda: self.vault.create(path, secret, key, hardware, key_only)) if create else (
                lambda: self.vault.unlock(path, secret, key, hardware, key_only, allow_recovery=recovery_checked))
            if reopen:
                operation = lambda: self.vault.reopen(secret, key, hardware, key_only, merge=merge, discard=discard, review=review)
            if import_options:
                operation = lambda: self.vault.import_database(path, password=secret, keyfile=key, yubikey=hardware,
                                                               no_password=key_only, **import_options)
            def unlocked(snapshot):
                if reopen:
                    dialog.set_can_close(True)
                    dialog.close()
                    self.quick_blob = self.quick_path = None
                    self.quick_attempts = 0
                    self.apply_refreshed(snapshot)
                    self.files.refreshed()
                elif create or import_options:
                    self.window.show_vault(snapshot)
                else:
                    self.show_unlocked(snapshot, resume=resume)
                if resume and not self.vault.unlocked:
                    return
                self.remember_unlocked({"password": secret, "keyfile": key,
                                        "yubikey": hardware, "no_password": key_only})
            def failed(message):
                dialog.set_can_close(True)
                box.set_sensitive(True)
                failure.set_label(message)
                failure.set_visible(True)
                password.grab_focus()
            if not self.run_job(operation, unlocked, failed if reopen else None) and resume:
                resume.cancel()
        action.connect("clicked", submit)
        password.connect("entry-activated", submit)
        if repeat:
            repeat.connect("entry-activated", submit)
        toolbar.set_content(scroll(box, natural=True))
        dialog.set_child(toolbar)
        dialog.connect("closed", lambda *_: (password.set_text(""), repeat.set_text("") if repeat else None))
        if reopen:
            self.present_dialog(dialog)
        elif resume:
            resume.present(dialog)
        else:
            self.present_unlock_prompt(dialog)
        password.grab_focus()

    def _quick_unlock_dialog(self, path, allow_recovery=False, resume=None):
        if resume:
            if not resume.reset():
                return
        else:
            self.lock()
        dialog = Adw.Dialog(title=_tr("Quick Unlock"), content_width=440)
        toolbar = Adw.ToolbarView()
        toolbar.add_top_bar(Adw.HeaderBar())
        box = margins(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18), 24)
        box.append(Gtk.Label(label=Path(path).name, css_classes=["title-2"], wrap=True))
        if resume:
            resume.add_vault_choice(dialog, box)
        password = Adw.PasswordEntryRow(title=_tr("Short Password"))
        group = Adw.PreferencesGroup()
        group.add(password)
        box.append(group)
        unlock = Gtk.Button(label=_tr("Unlock"), css_classes=["suggested-action", "pill"])
        full = Gtk.Button(label=_tr("Use Master Password"), css_classes=["pill"])
        box.append(unlock)
        box.append(full)
        def submit(*_):
            if self.busy or (resume and not resume.owns(dialog)):
                return
            short = password.get_text()
            password.set_text("")
            blob = self.quick_blob
            if resume:
                resume.release(dialog)
            dialog.close()
            def open_vault():
                try:
                    return self.vault.quick_unlock(path, blob, short, allow_recovery=allow_recovery)
                except EngineError as exc:
                    if exc.code == "quick_password":
                        self.quick_attempts += 1
                        remaining = 5 - self.quick_attempts
                        if not remaining:
                            self.quick_blob = None
                            raise VaultError("Quick unlock is disabled after five failed attempts. Use the master password.") from None
                        raise VaultError(f"The short password is incorrect. {remaining} attempts remain.") from None
                    if exc.code == "key_error":
                        self.quick_blob = None
                    raise
            def opened(snapshot):
                self.quick_attempts = 0
                self.show_unlocked(snapshot, resume=resume)
            if not self.run_job(open_vault, opened) and resume:
                resume.cancel()
        def use_full(*_):
            if self.busy or (resume and not resume.owns(dialog)):
                return
            if resume:
                resume.release(dialog)
            dialog.close()
            self._unlock_dialog(path, use_quick=False, recovery_checked=allow_recovery, resume=resume)
        unlock.connect("clicked", submit)
        password.connect("entry-activated", submit)
        full.connect("clicked", use_full)
        dialog.connect("closed", lambda *_: password.set_text(""))
        toolbar.set_content(scroll(box, natural=True))
        dialog.set_child(toolbar)
        if resume:
            resume.present(dialog)
        else:
            self.present_unlock_prompt(dialog)
        password.grab_focus()

    def focus_search(self):
        if self.vault.unlocked:
            self.window.search.grab_focus()

    def refresh(self):
        if self.vault.unlocked and not self.busy and not self.dialogs and not self.file_requests:
            self.files.reload()

    def apply_refreshed(self, snapshot):
        if self.application.autotype_flow:
            self.application.autotype_flow.cancel_for(self)
            if not self.vault.unlocked:
                return
        self.application.autotype_recent.clear(self)
        self.view_epoch += 1
        self.totp.clear()
        self.urls.clear()
        self.icons.clear()
        self.clear_clipboard()
        self.window.show_vault(snapshot)

    def edit_entry(self, entry=None, values=None):
        if not self.vault.unlocked or self.busy:
            return
        if entry and values is None:
            self.run_job(lambda: self.vault.editable_fields(entry), lambda result: self.edit_entry(entry, result))
            return
        values = values or {}
        dialog = Adw.Dialog(title=_tr("Edit Entry") if entry else _tr("New Entry"), content_width=520, content_height=600)
        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        save = Gtk.Button(label=_tr("Save"), css_classes=["suggested-action"])
        header.pack_end(save)
        toolbar.add_top_bar(header)
        box = margins(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=24), 24)
        fields = Adw.PreferencesGroup(title=_tr("Login Details"))
        title = Adw.EntryRow(title=_tr("Title"), text=entry.title if entry else "")
        username = Adw.EntryRow(title=_tr("Username"), text=values.get("UserName", self.vault.snapshot.default_username if not entry else ""))
        url = Adw.EntryRow(title=_tr("Website"), text=values.get("URL", ""))
        secret = Adw.PasswordEntryRow(title=_tr("New Password") if entry else _tr("Password"))
        dirty_password = [False]
        secret.connect("changed", lambda *_: dirty_password.__setitem__(0, True))
        for row in (title, username, url, secret):
            fields.add(row)
        box.append(fields)
        from .entry_defaults import Generation
        generation = Generation(self, dialog, secret, save, box)
        if entry:
            fields.set_description(_tr("Leave the password unchanged to keep the current one."))
        groups = [g for g in self.vault.snapshot.groups if g.addressable and not g.recycled]
        group = Adw.ComboRow(title=_tr("Group"), model=Gtk.StringList.new(group_labels(groups)))
        selected = entry.group if entry else (self.window.selected_group or self.vault.snapshot.root)
        group.set_selected(next((i for i, g in enumerate(groups) if g.identity == selected), 0))
        location = Adw.PreferencesGroup()
        location.add(group)
        box.append(location)
        def default_icon():
            inherited = groups[group.get_selected()]
            if not self.application.startup.inherit_group_icon:
                return {"icon": 0, "custom_icon": ""}
            return {"icon": inherited.icon if inherited.custom_icon or inherited.icon not in (48, 49) else 0,
                    "custom_icon": inherited.custom_icon}
        icon, decoration = appearance.icon_row(self, entry or SimpleNamespace(**default_icon()),
                                                website=lambda: url.get_text(), dialog=dialog)
        def changed_group(*_):
            if not entry and not icon.user_selected_icon:
                icon.select_icon(default_icon())
        group.connect("notify::selected", changed_group)
        visual = Adw.PreferencesGroup(title=_tr("Appearance"))
        visual.add(icon)
        foreground = appearance.color_row(_mark("Text Color"), entry.foreground if entry else "")
        background = appearance.color_row(_mark("Background Color"), entry.background if entry else "")
        visual.add(foreground)
        visual.add(background)
        box.append(visual)
        notes_group = Adw.PreferencesGroup(title=_tr("Notes"))
        notes = Gtk.TextView(wrap_mode=Gtk.WrapMode.WORD_CHAR, monospace=self.application.startup.monospace_notes,
                             top_margin=12, bottom_margin=12,
                             left_margin=12, right_margin=12, height_request=120)
        notes.get_buffer().set_text(values.get("Notes", ""))
        notes_group.add(Gtk.ScrolledWindow(child=notes, css_classes=["card"], overflow=Gtk.Overflow.HIDDEN,
                                            hscrollbar_policy=Gtk.PolicyType.NEVER, min_content_height=120))
        box.append(notes_group)
        advanced = Adw.PreferencesGroup(title=_tr("Entry Options"))
        tags = Adw.EntryRow(title=_tr("Tags (separated by semicolons)"), text=entry.tags if entry else "")
        expires = Adw.SwitchRow(title=_tr("Expires"), active=entry.expires if entry else False)
        expiry = Adw.EntryRow(title=_tr("Expiry (ISO 8601)"), text=entry.expiry if entry else "")
        override = Adw.EntryRow(title=_tr("URL Override"), text=entry.override_url if entry else "")
        exclude = Adw.SwitchRow(title=_tr("Exclude from Password Reports"), active=entry.exclude_reports if entry else False)
        for row in (tags, expires, expiry, override, exclude):
            advanced.add(row)
        box.append(advanced)
        def reference_notes(text):
            buffer = notes.get_buffer()
            buffer.delete_selection(True, True)
            buffer.insert_at_cursor(text, -1)
            notes.grab_focus()
        reference_views.menu(self, dialog, header, [
            (_tr('Title'), "T", lambda text: reference_views.insert_text(title, text)),
            (_tr('Username'), "U", lambda text: reference_views.insert_text(username, text)),
            (_tr('Password'), "P", lambda text: reference_views.insert_text(secret, text)),
            (_tr('Website'), "A", lambda text: reference_views.insert_text(url, text)),
            (_tr('Notes'), "N", reference_notes),
            (_tr('URL Override'), "A", lambda text: reference_views.insert_text(override, text)),
        ], entry)

        def submit(*_):
            if self.busy or generation.blocked:
                return
            buf = notes.get_buffer()
            fields = (groups[group.get_selected()].identity, title.get_text(), username.get_text(),
                      url.get_text(), buf.get_text(buf.get_start_iter(), buf.get_end_iter(), True),
                      secret.get_text() if not entry or dirty_password[0] else None, icon.target if entry else None)
            options = {"tags": tags.get_text(), "expires": expires.get_active(), **decoration,
                       "foreground": foreground.get_text(), "background": background.get_text(),
                       "override_url": override.get_text(), "exclude_reports": exclude.get_active()}
            if expires.get_active():
                options["expiry"] = expiry.get_text()
            self.run_job(lambda: self.vault.save_entry(*fields, **options),
                lambda snapshot: (dialog.close(), self.window.show_vault(snapshot), self.toast(_tr("Entry saved"))))
        save.connect("clicked", submit)
        toolbar.set_content(scroll(box, natural=True))
        dialog.set_child(toolbar)
        if self.present_dialog(dialog) and not entry and self.application.startup.generate_password_on_create:
            generation.request()

    def new_group(self):
        if not self.vault.unlocked or self.busy:
            return
        dialog = Adw.AlertDialog(heading=_tr("New Group"), body=_tr("Create a group inside the selected group."))
        name = Gtk.Entry(placeholder_text=_tr("Group name"), activates_default=True)
        dialog.set_extra_child(name)
        dialog.add_response("cancel", _tr("Cancel"))
        dialog.add_response("create", _tr("Create"))
        dialog.set_response_appearance("create", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response("create")
        parent = self.window.selected_group or self.vault.snapshot.root
        def respond(_dialog, response):
            if response == "create":
                value = name.get_text()
                self.run_job(lambda: self.vault.add_group(parent, value), self.window.show_vault)
        dialog.connect("response", respond)
        self.present_dialog(dialog)

    def delete_entry(self, entry):
        from .trash_views import choose
        choose(self, entries=[entry])

    def delete_entries(self, entries, permanent=False):
        from .trash_views import choose
        entries = list(entries)
        if entries:
            choose(self, "purge" if permanent else "delete", entries=entries, bulk=True)

    def move_entries(self, entries):
        entries = list(entries)
        if entries:
            from .transfer_views import choose
            choose(self, entries)

    def move_group(self, group):
        from .transfer_views import choose
        choose(self, source_group=group.identity)

    def move_entry(self, entry):
        from .transfer_views import choose
        choose(self, [entry])

    def open_entry_url(self, entry=None, override=False):
        entry = entry or self.window.selected_entry
        if entry:
            self.urls.open(entry, override)

    def confirm_change(self, heading, body, label, operation):
        if self.busy:
            return
        dialog = Adw.AlertDialog(heading=heading, body=body)
        dialog.add_response("cancel", _tr("Cancel"))
        dialog.add_response("apply", label)
        dialog.set_response_appearance("apply", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.connect("response", lambda _d, response: self.run_job(operation, self.window.show_vault)
                       if response == "apply" else None)
        self.present_dialog(dialog)

    def edit_group(self):
        if not self.vault.unlocked or self.busy:
            return
        selected = self.window.selected_group or self.vault.snapshot.root
        current = next(g for g in self.vault.snapshot.groups if g.identity == selected)
        dialog = Adw.Dialog(title=_tr("Edit Group"), content_width=480)
        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        save = Gtk.Button(label=_tr("Save"), css_classes=["suggested-action"])
        header.pack_end(save)
        toolbar.add_top_bar(header)
        box = margins(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=24), 24)
        fields = Adw.PreferencesGroup()
        name = Adw.EntryRow(title=_tr("Name"), text=current.name)
        fields.add(name)
        groups = [g for g in self.vault.snapshot.groups if not g.recycled and g.identity != selected]
        parent = Adw.ComboRow(title=_tr("Parent Group"), model=Gtk.StringList.new(group_labels(groups)))
        parent.set_selected(next((i for i, g in enumerate(groups) if g.identity == current.parent), 0))
        parent.set_sensitive(bool(current.parent))
        if not current.recycled:
            fields.add(parent)
        icon, decoration = appearance.icon_row(self, current, dialog=dialog)
        fields.add(icon)
        icon_scope = Adw.ComboRow(title=_tr("Apply Icon To"), model=Gtk.StringList.new([
            _tr("This Group Only"), _tr("Also Child Groups"), _tr("Also Child Entries"), _tr("All Children")]),
            sensitive=current.addressable)
        fields.add(icon_scope)
        box.append(fields)
        from .group_icon_views import Changes
        icon_changes = Changes(self, dialog, box, save)
        options = Adw.PreferencesGroup(title=_tr("Group Options"))
        tags = Adw.EntryRow(title=_tr("Tags (separated by semicolons)"), text=current.tags)
        searching = Adw.ComboRow(title=_tr("Search Entries"), model=Gtk.StringList.new([_tr("Inherit"), _tr("Enabled"), _tr("Disabled")]))
        searching.set_selected(current.searching)
        expires = Adw.SwitchRow(title=_tr("Expires"), active=current.expires)
        expiry = Adw.EntryRow(title=_tr("Expiry (ISO 8601)"), text=current.expiry)
        for option in (tags, searching, expires, expiry):
            options.add(option)
        box.append(options)
        notes = Gtk.TextView(wrap_mode=Gtk.WrapMode.WORD_CHAR, height_request=120, monospace=self.application.startup.monospace_notes,
                             left_margin=12, right_margin=12, top_margin=12, bottom_margin=12)
        notes.get_buffer().set_text(current.notes)
        notes_group = Adw.PreferencesGroup(title=_tr("Notes"))
        notes_group.add(Gtk.ScrolledWindow(child=notes, css_classes=["card"], overflow=Gtk.Overflow.HIDDEN,
                                            hscrollbar_policy=Gtk.PolicyType.NEVER, min_content_height=120))
        box.append(notes_group)
        auto_type = Gtk.Button(label=_tr("Auto-Type Settings…"))
        auto_type.connect("clicked", lambda *_: autotype_views.settings(self, group=current.identity))
        box.append(auto_type)
        from . import browser_options
        browser = Gtk.Button(label=_tr("Browser Integration…"), sensitive=not current.recycled and current.addressable)
        browser.connect("clicked", lambda *_: browser_options.settings(self, group=current.identity))
        box.append(browser)
        sharing = Gtk.Button(label=_tr("KeeShare Settings…"), sensitive=not current.recycled)
        sharing.connect("clicked", lambda *_: keeshare_views.settings(self, current.identity))
        box.append(sharing)
        if current.parent:
            transfer = Gtk.Button(label=_tr("Copy or Move Group…"))
            transfer.connect("clicked", lambda *_: (dialog.close(), self.move_group(current)))
            box.append(transfer)
        def submit(*_):
            buf = notes.get_buffer()
            values = (current.identity, name.get_text(), buf.get_text(buf.get_start_iter(), buf.get_end_iter(), True),
                      groups[parent.get_selected()].identity if current.parent and not current.recycled else None)
            advanced = {**decoration, "tags": tags.get_text(), "searching": searching.get_selected(),
                        "expires": expires.get_active()}
            if expires.get_active():
                advanced["expiry"] = expiry.get_text()
            if icon_scope.get_selected():
                icon_changes.start(values, advanced, icon_scope.get_selected())
                return
            self.run_job(lambda: self.vault.save_group(*values, **advanced),
                         lambda snapshot: (dialog.close(), self.window.show_vault(snapshot)))
        save.connect("clicked", submit)
        from .trash_views import choose as trash
        def trash_action(label, action, *, whole_bin=False, destructive=False):
            control = Gtk.Button(label=label, sensitive=current.addressable)
            if destructive:
                control.add_css_class("destructive-action")
            control.connect("clicked", lambda *_: (dialog.close(), trash(
                self, action, groups=() if whole_bin else [current.identity])))
            box.append(control)
        if current.identity == self.vault.snapshot.recycle_bin:
            trash_action("Restore All Contents…", "restore_all", whole_bin=True)
            trash_action("Empty Recycle Bin…", "empty", whole_bin=True, destructive=True)
        elif current.recycled:
            trash_action("Restore Group…", "restore")
            trash_action("Delete Group Permanently…", "delete", destructive=True)
        elif current.parent:
            trash_action("Delete Group…", "delete", destructive=True)
        toolbar.set_content(scroll(box, natural=True))
        dialog.set_child(toolbar)
        dialog.connect("closed", lambda *_: (name.set_text(""), notes.get_buffer().set_text("")))
        self.present_dialog(dialog)

    def edit_attribute(self, entry, name=None, info=None):
        if self.busy:
            return
        if name is not None and info is None:
            self.run_job(lambda: self.vault.attribute_info(entry, name, review=True),
                         lambda result: self.edit_attribute(entry, name, result))
            return
        info = info or {}
        dialog = Adw.Dialog(title=_tr("Custom Attribute"), content_width=440)
        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        save = Gtk.Button(label=_tr("Save"), css_classes=["suggested-action"])
        header.pack_end(save)
        toolbar.add_top_bar(header)
        box = margins(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18), 24)
        fields = Adw.PreferencesGroup()
        key = Adw.EntryRow(title=_tr("Name"), text=name or "")
        from .attribute_views import suggestions
        suggestions(self, dialog, entry, key)
        value = Adw.PasswordEntryRow(title=_tr("Value"), text=info.get("value", ""))
        protected = Adw.SwitchRow(title=_tr("Protect Value"), active=info.get("protected", True))
        for row in (key, value, protected):
            fields.add(row)
        box.append(fields)
        reference_views.menu(self, dialog, header, [
            (_tr('Value'), "P", lambda text: reference_views.insert_text(value, text)),
        ])
        def submit(*_):
            params = (entry, key.get_text(), value.get_text(), protected.get_active())
            self.run_job(lambda: self.vault.set_attribute(*params, original_name=name or "", revision=info.get("revision")),
                         lambda snapshot: (dialog.close(), self.window.show_vault(snapshot)))
        save.connect("clicked", submit)
        if name is not None:
            remove = Gtk.Button(label=_tr("Delete Attribute…"), css_classes=["destructive-action"])
            remove.connect("clicked", lambda *_: (dialog.close(), self.confirm_change(
                "Delete Custom Attribute?", name, "Delete", lambda: self.vault.remove_attribute(entry, name, revision=info.get("revision")))))
            box.append(remove)
        toolbar.set_content(box)
        dialog.set_child(toolbar)
        dialog.connect("closed", lambda *_: value.set_text(""))
        self.present_dialog(dialog)

    def setup_totp(self, entry, settings=None):
        self.totp.setup(entry, settings)

    def show_history(self, entry, history=None):
        history_views.show(self, entry, history)

    def import_attachment(self, entry, source):
        if not self.vault.unlocked or self.busy:
            return
        if Path(source).name in entry.attachments:
            self.confirm_change("Replace Existing Attachment?", Path(source).name, "Replace",
                lambda: self.vault.import_attachment(entry, source, replace=True))
        else:
            self.run_job(lambda: self.vault.import_attachment(entry, source), self.window.show_vault)

    def generator(self, on_apply=None):
        return generator_views.show(self, on_apply)

    def shortcuts(self):
        from .shortcut_views import help_dialog
        help_dialog(self)

    def about(self):
        dialog = Adw.AboutDialog(application_name="Keyslot", application_icon=ICON_NAME,
            developer_name="Keyslot Contributors", version=VERSION,
            comments="A native GNOME client for KeePassXC databases.\nEarly development · feature parity is incomplete.",
            license_type=Gtk.License.GPL_3_0,
            developers=["Keyslot Contributors"], copyright="© 2026 Keyslot Contributors")
        self.present_dialog(dialog)


class DatabaseView(Gtk.Box):
    def __init__(self, app):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, vexpand=True, hexpand=True)
        self.app = app
        self.selected_group = None
        self.selected_entry = None
        self.snapshot = None
        self.search_matches = None
        self.search_generation = 0
        self.selection_mode = False
        self.rendering_entries = False
        self.refreshing_groups = False
        self.entry_count = 0
        self.selection_anchor = None
        self.set_size_request(360, 360)
        self.toasts = Adw.ToastOverlay()
        self.stack = Gtk.Stack()
        self.toasts.set_child(self.stack)
        self.breakpoints = Adw.BreakpointBin(vexpand=True, hexpand=True, child=self.toasts,
                                             width_request=360, height_request=360)
        self.append(self.breakpoints)
        self._build_locked()
        self._build_vault()
        self.stack.set_visible_child_name("locked")

    def _build_locked(self):
        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        header.set_title_widget(Adw.WindowTitle(title="Keyslot"))
        header.pack_end(self.app.host_window.menu())
        toolbar.add_top_bar(header)
        self.welcome = Adw.StatusPage(icon_name=ICON_NAME, title=_tr("Your Passwords, Safely Kept"),
                                     description=_tr("Open a KeePass database to get started."))
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, halign=Gtk.Align.CENTER)
        open_button = Gtk.Button(label=_tr("Open Database…"), css_classes=["suggested-action", "pill"], action_name="win.open")
        create_button = Gtk.Button(label=_tr("New Database…"), css_classes=["pill"], action_name="win.new")
        self.unlock_button = Gtk.Button(label=_tr("Unlock Database"), css_classes=["suggested-action", "pill"], visible=False)
        self.unlock_button.connect("clicked", lambda *_: self.app.unlock_dialog(str(self.app.path)))
        self.locked_spinner = Gtk.Spinner(visible=False, halign=Gtk.Align.CENTER)
        box.append(self.locked_spinner)
        box.append(self.unlock_button)
        box.append(open_button)
        box.append(create_button)
        self.welcome.set_child(box)
        toolbar.set_content(self.welcome)
        self.stack.add_named(toolbar, "locked")

    def _build_vault(self):
        self.outer = Adw.OverlaySplitView(min_sidebar_width=200, max_sidebar_width=240)
        sidebar = Adw.ToolbarView()
        head = Adw.HeaderBar(show_start_title_buttons=True, show_end_title_buttons=False)
        head.set_title_widget(Adw.WindowTitle(title=_tr("Groups")))
        from . import property_views
        head.pack_end(button("document-properties-symbolic", _tr('Group Properties'),
            lambda: property_views.show(self.app, group=self.selected_group or self.app.vault.snapshot.root) if self.app.vault.unlocked else None))
        sidebar.add_top_bar(head)
        side_content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.groups = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE, css_classes=["navigation-sidebar"])
        self.groups.connect("row-selected", self._select_group)
        side_content.append(scroll(self.groups))
        new_group = Gtk.Button(label=_tr("New Group"), margin_start=12,
                               margin_end=12, margin_bottom=12)
        new_group.connect("clicked", lambda *_: self.app.new_group())
        side_content.append(new_group)
        edit_group = Gtk.Button(label=_tr("Edit / Move Group…"), margin_start=12, margin_end=12, margin_bottom=12)
        edit_group.connect("clicked", lambda *_: self.app.edit_group())
        side_content.append(edit_group)
        sidebar.set_content(side_content)
        self.outer.set_sidebar(sidebar)
        self.inner = Adw.NavigationSplitView(min_sidebar_width=280, max_sidebar_width=380, sidebar_width_fraction=0.42)
        list_toolbar = Adw.ToolbarView()
        list_header = Adw.HeaderBar(show_start_title_buttons=True, show_end_title_buttons=False)
        self.list_header = list_header
        self.list_title = Adw.WindowTitle(title=_tr("All Entries"), subtitle=_tr("0 entries"))
        list_header.set_title_widget(self.list_title)
        list_header.pack_start(button("sidebar-show-symbolic", _tr('Show Groups'), lambda: self.outer.set_show_sidebar(not self.outer.get_show_sidebar())))
        self.new_entry_button = button("list-add-symbolic", _tr('New Entry (Ctrl+N)'), self.app.edit_entry)
        list_header.pack_end(self.new_entry_button)
        self.selection_toggle = Gtk.ToggleButton(icon_name="selection-mode-symbolic", tooltip_text=_tr("Select Entries"),
                                                 valign=Gtk.Align.CENTER)
        self.selection_toggle.connect("toggled", lambda toggle: self.set_selection_mode(toggle.get_active()))
        list_header.pack_end(self.selection_toggle)
        self.selection_cancel = Gtk.Button(label=_tr("Cancel"), visible=False, valign=Gtk.Align.CENTER)
        self.selection_cancel.connect("clicked", lambda *_: self.set_selection_mode(False))
        list_header.pack_end(self.selection_cancel)
        list_menu = self.app.host_window.menu()
        list_menu.set_visible(False)
        list_header.pack_end(list_menu)
        list_toolbar.add_top_bar(list_header)
        entries_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.search = Gtk.SearchEntry(placeholder_text=_tr("Search passwords"), hexpand=True)
        self.search.connect("search-changed", self._search_changed)
        from .search_view import SearchOptions
        self.search_tools = SearchOptions(self)
        search_box = Gtk.Box(spacing=6, margin_top=12, margin_start=12, margin_end=12, margin_bottom=12)
        search_box.append(self.search)
        search_box.append(self.search_tools.button)
        entries_box.append(search_box)
        entries_box.append(self.search_tools.status)
        self.entries = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE, css_classes=["boxed-list"], valign=Gtk.Align.START)
        self.entries.connect("row-selected", self._select_entry)
        self.entries.connect("selected-rows-changed", self._selection_changed)
        self.entries.connect("row-activated", lambda *_: self.inner.set_show_content(True) if not self.selection_mode else None)
        keys = Gtk.EventControllerKey()
        keys.connect("key-pressed", self._entry_keys)
        self.entries.add_controller(keys)
        clicks = Gtk.GestureClick(button=1, propagation_phase=Gtk.PropagationPhase.CAPTURE)
        clicks.connect("pressed", self._entry_clicked)
        self.entries.add_controller(clicks)
        secondary = Gtk.GestureClick(button=3, propagation_phase=Gtk.PropagationPhase.CAPTURE)
        secondary.connect("pressed", self._entry_secondary)
        self.entries.add_controller(secondary)
        long_press = Gtk.GestureLongPress(touch_only=True, propagation_phase=Gtk.PropagationPhase.CAPTURE)
        long_press.connect("pressed", lambda gesture, x, y: self._entry_secondary(gesture, 1, x, y))
        self.entries.add_controller(long_press)
        from . import drag_drop
        entry_scroll = scroll(margins(self.entries, 12))
        entry_overlay = Gtk.Overlay(child=entry_scroll)
        self.entry_drag_layer = Gtk.Fixed(can_target=False, overflow=Gtk.Overflow.HIDDEN)
        entry_overlay.add_overlay(self.entry_drag_layer)
        drag_drop.entry_list(self.app, self.entries, entry_scroll)
        entries_box.append(entry_overlay)
        self.empty_label = Gtk.Label(label=_tr("No entries found"), visible=False, margin_bottom=24, css_classes=["dim-label"])
        entries_box.append(self.empty_label)
        list_toolbar.set_content(entries_box)
        self.selection_bar = Gtk.ActionBar(revealed=False)
        self.select_all = button("edit-select-all-symbolic", _tr('Select All'), self.toggle_all)
        self.selection_bar.pack_start(self.select_all)
        self.bulk_transfer = Gtk.Button(label=_tr("Copy or Move…"), valign=Gtk.Align.CENTER)
        self.bulk_transfer.connect("clicked", lambda *_: self.app.move_entries(self.selected_entries()))
        self.selection_bar.set_center_widget(self.bulk_transfer)
        from . import trash_views
        self.bulk_restore = Gtk.Button(label=_tr("Restore…"), valign=Gtk.Align.CENTER, visible=False)
        self.bulk_restore.connect("clicked", lambda *_: trash_views.choose(
            self.app, "restore", entries=self.selected_entries(), bulk=True))
        self.selection_bar.pack_end(self.bulk_restore)
        self.bulk_recycle = button("user-trash-symbolic", _tr('Delete Selected Entries'),
                                   lambda: self.app.delete_entries(self.selected_entries()))
        self.selection_bar.pack_end(self.bulk_recycle)
        from . import entry_actions
        self.bulk_more = entry_actions.selection_menu(self.app, self.selected_entries)
        self.selection_bar.pack_end(self.bulk_more)
        list_toolbar.add_bottom_bar(self.selection_bar)
        self.inner.set_sidebar(Adw.NavigationPage(title=_tr("Entries"), child=list_toolbar))
        detail_toolbar = Adw.ToolbarView()
        detail_header = Adw.HeaderBar(show_start_title_buttons=False, show_end_title_buttons=True)
        self.database_title = Adw.WindowTitle(title="Keyslot")
        detail_header.set_title_widget(self.database_title)
        detail_header.pack_end(self.app.host_window.menu())
        self.spinner = Gtk.Spinner(visible=False)
        detail_header.pack_end(self.spinner)
        detail_header.pack_end(button("changes-prevent-symbolic", _tr('Lock Database (Ctrl+L)'), self.app.request_lock))
        self.save_button = button("document-save-symbolic", _tr('Save Vault (Ctrl+S)'), self.app.save)
        detail_header.pack_end(self.save_button)
        detail_toolbar.add_top_bar(detail_header)
        self.detail = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=24)
        detail_toolbar.set_content(scroll(Adw.Clamp(child=margins(self.detail, 24), maximum_size=620)))
        self.inner.set_content(Adw.NavigationPage(title=_tr("Entry Details"), child=detail_toolbar))
        self.outer.set_content(self.inner)
        self.stack.add_named(self.outer, "vault")
        for width, target in [(950, self.outer), (650, self.inner)]:
            breakpoint = Adw.Breakpoint.new(Adw.BreakpointCondition.parse(f"max-width: {width}sp"))
            breakpoint.add_setter(target, "collapsed", True)
            if width == 650:
                breakpoint.add_setter(self.outer, "collapsed", True)
                breakpoint.add_setter(list_header, "show-end-title-buttons", True)
                breakpoint.add_setter(list_menu, "visible", True)
            self.breakpoints.add_breakpoint(breakpoint)
        self._empty_detail()

    def set_busy(self, busy):
        self.spinner.set_visible(busy)
        self.spinner.set_spinning(busy)
        self.locked_spinner.set_visible(busy)
        self.locked_spinner.set_spinning(busy)
        for widget in (self.groups, self.entries, self.detail, self.selection_toggle, self.selection_cancel, self.selection_bar):
            widget.set_sensitive(not busy)
        self._save_state(busy)

    def _save_state(self, busy):
        modified = bool(self.app.vault.unlocked and self.app.vault.snapshot.modified)
        if modified and self.app.vault.snapshot.non_data_only and self.app.application.startup.auto_save_non_data:
            modified = False
        self.save_button.set_sensitive(modified and not busy)
        self.save_button.set_visible(not self.app.application.startup.auto_save or modified)
        status = [_tr("Recovery Copy")] if self.app.vault.unlocked and self.app.vault.snapshot.recovery_copy else []
        if modified:
            status.append(_tr("Unsaved Changes"))
        self.database_title.set_subtitle(" · ".join(status))
        if action := self.app.host_window.lookup_action("save"):
            action.set_enabled(modified and not busy)
        if action := self.app.host_window.lookup_action("save-as"):
            action.set_enabled(self.app.vault.unlocked and not busy)

    def show_locked(self):
        from . import drag_drop
        drag_drop.cancel(self.app)
        self.stack.set_visible_child_name("locked")
        self.snapshot = None
        self.set_selection_mode(False)
        self.selected_entry = None
        self.selected_group = None
        self.search_matches = None
        self.search_generation += 1
        self.search.set_text("")
        self.search_tools.clear()
        clear(self.entries)
        self.entry_count = 0
        clear(self.groups)
        self._empty_detail()
        self.database_title.set_title("Keyslot")
        has_path = self.app.path is not None
        self.welcome.set_title(_tr("Database Locked") if has_path else _tr("Your Passwords, Safely Kept"))
        self.welcome.set_description(_tr("Unlock your database to access your passwords.") if has_path else _tr("Open a KeePass database to get started."))
        self.unlock_button.set_visible(has_path)
        self.stack.set_visible_child_name("locked")
        self.app.emit_state()

    def show_vault(self, snapshot):
        if not self.app.vault.unlocked:
            self.show_locked()
            return
        if snapshot is not self.app.vault.snapshot:
            return
        monitor = getattr(self.app.application, "desktop_lock", None)
        if monitor and monitor.blocked:
            self.app.lock()
            return
        self.app.pending_unlock = None
        self.app.dismiss_unlock_prompt()
        previous = self.selected_entry.uuid if self.selected_entry else None
        selection = {entry.uuid for entry in self.selected_entries()}
        self.snapshot = snapshot
        self.database_title.set_title(snapshot.name or self.app.vault.path.stem)
        self._save_state(self.app.busy)
        self.stack.set_visible_child_name("vault")
        old_group = self.selected_group
        self.refreshing_groups = True
        clear(self.groups)
        all_row = Adw.ActionRow(title=_tr("All Entries"))
        all_row.group_path = None
        all_row.add_prefix(Gtk.Image(icon_name="view-list-symbolic"))
        self.groups.append(all_row)
        selected = all_row
        parents = {group.parent for group in snapshot.groups if group.parent}
        hidden, collapsed = set(), set()
        for group in snapshot.groups:
            if group.parent in hidden or group.parent in collapsed:
                hidden.add(group.identity)
                continue
            row = Adw.ActionRow(title=GLib.markup_escape_text(group.name or _tr("Database")))
            row.add_prefix(self.app.icons.image(group, 24))
            row.set_margin_start(min(group.depth, 6) * 10)
            row.group_path = group.identity
            row.group_name = group.name
            if group.identity in parents:
                toggle = button("pan-down-symbolic" if group.expanded else "pan-end-symbolic",
                    _tr("Collapse Group") if group.expanded else _tr("Expand Group"),
                    lambda group=group: self._toggle_group(group))
                toggle.add_css_class("flat")
                row.add_suffix(toggle)
                if not group.expanded:
                    collapsed.add(group.identity)
            from . import drag_drop
            drag_drop.group_row(self.app, row, group)
            self.groups.append(row)
            if old_group == group.identity:
                selected = row
        self.groups.select_row(selected)
        self.refreshing_groups = False
        if self.search.get_text().strip():
            self.search_tools.previous, self.search_tools.selection = previous, selection
            self._search_changed(passive=True)
        else:
            self.render_entries(previous, selection)
        self.app.emit_state()

    def _toggle_group(self, group):
        if self.app.busy or not self.app.vault.unlocked:
            return
        def updated(snapshot):
            self.selected_group = group.identity
            self.show_vault(snapshot)
        self.app.run_job(lambda: self.app.vault.set_group_expanded(group.identity, not group.expanded), updated)

    def _select_group(self, _list, row):
        if not row:
            return
        self.selected_group = row.group_path
        self.list_title.set_title(_tr("All Entries") if row.group_path is None else row.group_name)
        if self.refreshing_groups:
            return
        if self.search.get_text().strip():
            self._search_changed(passive=True)
        else:
            self.render_entries()
        if self.outer.get_collapsed():
            self.outer.set_show_sidebar(False)

    def render_entries(self, previous=None, selection=None):
        from . import drag_drop
        drag_drop.cancel(self.app)
        self.app.previews.clear()
        if not self.snapshot:
            return
        previous = previous or (self.selected_entry.uuid if self.selected_entry else None)
        if selection is None:
            selection = {entry.uuid for entry in self.selected_entries()}
        self.rendering_entries = True
        clear(self.entries)
        self.selected_entry = None
        query = self.search.get_text().strip()
        groups = self.search_tools.browsing_groups() if not query else None
        selected_recycled = any(group.identity == self.selected_group and group.recycled for group in self.snapshot.groups)
        title = "All Entries" if self.selected_group is None else next(
            (group.name for group in self.snapshot.groups if group.identity == self.selected_group), "Entries")
        self.list_title.set_title(_tr("Search Results") if query else title)
        rows = []
        candidates = self.snapshot.entries if not query or self.search_matches is not None else ()
        for entry in ordered_entries(self.snapshot) if candidates else ():
            if query:
                if self.search_matches is None or entry.uuid not in self.search_matches:
                    continue
            elif (entry.recycled and not selected_recycled) or (groups is not None and entry.group not in groups):
                continue
            subtitle = ("••••••" if self.app.application.startup.hide_usernames else entry.username) if entry.username else (
                entry.url or entry.group_path or entry.group)
            row = Adw.ActionRow(title=GLib.markup_escape_text(entry.title or _tr("Untitled Entry")), subtitle=GLib.markup_escape_text(subtitle))
            row.entry = entry
            check = Gtk.CheckButton(valign=Gtk.Align.CENTER)
            check.update_property([Gtk.AccessibleProperty.LABEL], [_trf("Select {title}", title=entry.title or _tr("Untitled Entry"))])
            check.connect("toggled", self._toggle_entry, row)
            row.selection_check = check
            avatar = self.app.icons.image(entry, 32)
            prefix = Gtk.Stack(valign=Gtk.Align.CENTER, width_request=32)
            prefix.add_named(avatar, "icon")
            prefix.add_named(check, "check")
            prefix.set_visible_child_name("check" if self.selection_mode else "icon")
            row.add_prefix(prefix)
            hover = Gtk.EventControllerMotion()
            hover.connect("enter", lambda *_args, prefix=prefix: prefix.set_visible_child_name("check"))
            hover.connect("leave", lambda *_args, prefix=prefix: prefix.set_visible_child_name("check" if self.selection_mode else "icon"))
            row.add_controller(hover)
            appearance.style_row(row, entry)
            from . import drag_drop
            drag_drop.entry_row(self.app, row, entry)
            if entry.totp:
                row.add_suffix(Gtk.Image(icon_name="alarm-symbolic", tooltip_text=_tr("One-Time Password Available")))
            row.set_activatable(True)
            self.entries.append(row)
            rows.append(row)
        subtitle = ("Press Enter to Search" if self.search_tools.state == "waiting" else
                    "Searching…" if self.search_tools.state == "pending" else
                    "Search Failed" if self.search_tools.state == "error" else f"{len(rows)} entries")
        self.list_title.set_subtitle(subtitle if query else _ntrf('{count} entry', '{count} entries', len(rows)))
        self.entry_count = len(rows)
        self.empty_label.set_visible(not rows and (not query or self.search_tools.state == "ready"))
        if self.selection_mode:
            for row in rows:
                if row.entry.uuid in selection:
                    self.entries.select_row(row)
        elif rows:
            selected = next((r for r in rows if r.entry.uuid == previous), rows[0])
            self.entries.select_row(selected)
        self.rendering_entries = False
        if self.selection_mode:
            self._selection_changed()
        elif rows:
            self._select_entry(self.entries, self.entries.get_selected_row())
        else:
            self._empty_detail()

    def selected_entries(self):
        return [row.entry for row in self.entries.get_selected_rows()]

    def set_selection_mode(self, enabled):
        if enabled and (not self.snapshot or self.app.busy):
            self.selection_toggle.set_active(False)
            return
        if self.selection_mode == enabled:
            return
        selection = {entry.uuid for entry in self.selected_entries()}
        previous = next(iter(selection), None)
        self.selection_mode = enabled
        self.selection_toggle.set_active(enabled)
        self.selection_toggle.set_visible(not enabled)
        self.selection_cancel.set_visible(enabled)
        self.new_entry_button.set_visible(not enabled)
        (self.list_header.add_css_class if enabled else self.list_header.remove_css_class)("selection-mode")
        if not enabled:
            self.selection_anchor = None
        self.selection_toggle.set_tooltip_text(_tr("Finish Selecting Entries") if enabled else _tr("Select Entries"))
        self.selection_bar.set_revealed(enabled)
        self.entries.set_selection_mode(Gtk.SelectionMode.MULTIPLE if enabled else Gtk.SelectionMode.SINGLE)
        if self.snapshot:
            self.list_title.set_title(_tr("All Entries") if self.selected_group is None else next(
                (item.name for item in self.snapshot.groups if item.identity == self.selected_group), "Entries"))
        self.render_entries(previous, selection)

    def _toggle_entry(self, check, row):
        if self.rendering_entries:
            return
        if not self.selection_mode:
            if check.get_active():
                self.begin_selection(row.entry.uuid)
            return
        if check.get_active() == row.is_selected():
            return
        (self.entries.select_row if check.get_active() else self.entries.unselect_row)(row)

    def begin_selection(self, identifier, gesture=None):
        if self.app.busy:
            return
        if gesture:
            gesture.set_state(Gtk.EventSequenceState.CLAIMED)
        if not self.selection_mode:
            self.set_selection_mode(True)
            self.entries.unselect_all()
        row = self.entries.get_first_child()
        while row:
            if row.entry.uuid == identifier:
                self.entries.select_row(row)
                self.selection_anchor = identifier
                break
            row = row.get_next_sibling()

    def _entry_clicked(self, gesture, _presses, _x, y):
        if not self.selection_mode or self.app.busy:
            return
        row = self.entries.get_row_at_y(int(y))
        if not row:
            return
        picked = self.entries.pick(_x, y, Gtk.PickFlags.DEFAULT)
        while picked and picked is not self.entries:
            if getattr(picked, "keyslot_drag_handle", False):
                return
            picked = picked.get_parent()
        gesture.set_state(Gtk.EventSequenceState.CLAIMED)
        state = gesture.get_current_event_state()
        if state & Gdk.ModifierType.SHIFT_MASK and self.selection_anchor:
            rows = []
            child = self.entries.get_first_child()
            while child:
                rows.append(child)
                child = child.get_next_sibling()
            anchor = next((item for item in rows if item.entry.uuid == self.selection_anchor), row)
            first, last = sorted((anchor.get_index(), row.get_index()))
            self.rendering_entries = True
            if not state & Gdk.ModifierType.CONTROL_MASK:
                self.entries.unselect_all()
            for item in rows[first:last + 1]:
                self.entries.select_row(item)
            self.rendering_entries = False
            self._selection_changed()
        else:
            self.selection_anchor = row.entry.uuid
            (self.entries.unselect_row if row.is_selected() else self.entries.select_row)(row)

    def _entry_secondary(self, gesture, _presses, _x, y):
        row = self.entries.get_row_at_y(int(y))
        if row:
            self.begin_selection(row.entry.uuid, gesture)

    def toggle_all(self):
        if not self.selection_mode:
            return
        count = len(self.selected_entries())
        total = self.entry_count
        (self.entries.unselect_all if count == total else self.entries.select_all)()

    def _selection_changed(self, *_):
        if not self.selection_mode or self.rendering_entries:
            return
        self.app.type_fields.clear()
        self.app.previews.clear()
        entries = self.selected_entries()
        count = len(entries)
        self.selected_entry = None
        self.list_title.set_title(_trf('{arg0} Selected', arg0=count))
        self.select_all.set_tooltip_text(_tr("Deselect All") if count == self.entry_count else _tr("Select All"))
        self.select_all.set_sensitive(self.entry_count > 0)
        eligible = bool(entries) and all(not entry.recycled for entry in entries)
        restorable = bool(entries) and all(entry.recycled for entry in entries)
        self.bulk_transfer.set_sensitive(bool(entries) and all(entry.addressable for entry in entries))
        self.bulk_restore.set_visible(restorable)
        self.bulk_restore.set_sensitive(restorable and all(entry.addressable for entry in entries))
        self.bulk_recycle.set_sensitive(bool(entries) and all(entry.addressable for entry in entries))
        self.bulk_more.set_sensitive(eligible and all(entry.addressable for entry in entries))
        row = self.entries.get_first_child()
        while row:
            if check := getattr(row, "selection_check", None):
                check.set_active(row.is_selected())
            row = row.get_next_sibling()
        clear(self.detail)
        self.detail.append(Adw.StatusPage(title=_ntrf('{count} Entry Selected', '{count} Entries Selected', count) if count else _tr("Select Entries"),
            icon_name="edit-select-all-symbolic", description=_tr("Use the actions below the entry list to copy, move, restore, delete or edit tags and expiry.")))
        self.app.application.shortcuts.refresh_state()

    def _entry_keys(self, _keys, keyval, _code, state):
        from .shortcuts import MODIFIERS
        mods = state & MODIFIERS
        if keyval == Gdk.KEY_Escape and not mods and self.selection_mode:
            self.set_selection_mode(False)
            return True
        if (keyval == Gdk.KEY_Menu and not mods) or (keyval == Gdk.KEY_F10 and mods == Gdk.ModifierType.SHIFT_MASK):
            selected = self.selected_entries()
            if selected:
                self.begin_selection(selected[0].uuid)
                return True
        if keyval in (Gdk.KEY_a, Gdk.KEY_A) and mods in (Gdk.ModifierType.CONTROL_MASK,
                Gdk.ModifierType.CONTROL_MASK | Gdk.ModifierType.SHIFT_MASK):
            self.set_selection_mode(True)
            if state & Gdk.ModifierType.SHIFT_MASK:
                self.entries.unselect_all()
            else:
                self.entries.select_all()
            return True
        return False

    def _search_changed(self, *_, passive=False):
        self.search_tools.changed(passive=passive)

    def _select_entry(self, _list, row):
        if row and not self.selection_mode and not self.rendering_entries:
            self.selected_entry = row.entry
            self.render_detail(row.entry)
            self.app.application.shortcuts.refresh_state()

    def _empty_detail(self):
        self.app.type_fields.clear()
        self.type_status = None
        self.app.previews.clear()
        self.app.totp.clear()
        clear(self.detail)
        self.detail.append(Adw.StatusPage(title=_tr("Select an Entry"), icon_name="dialog-password-symbolic",
                                         description=_tr("Your login details will appear here.")))
        self.app.application.shortcuts.refresh_state()

    def render_detail(self, entry):
        self.type_status = None
        self.app.type_fields.select(self.app, entry)
        self.app.previews.clear()
        self.app.totp.clear()
        clear(self.detail)
        hero = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, halign=Gtk.Align.CENTER)
        hero.append(self.app.icons.image(entry, 72))
        hero.append(Gtk.Label(label=entry.title, wrap=True, css_classes=["title-1"]))
        hero.append(Gtk.Label(label=entry.group_path or entry.group, wrap=True, css_classes=["dim-label"]))
        self.detail.append(hero)
        fields = Adw.PreferencesGroup()
        fields.add(self.app.previews.field(entry, "UserName", _tr("Username")))
        fields.add(self.app.previews.field(entry, "Password", _tr("Password")))
        if entry.url:
            website = Adw.ActionRow(title=_tr("Website"), subtitle=GLib.markup_escape_text(entry.url))
            website.add_suffix(button("adw-external-link-symbolic", _tr('Open Entry URL'), lambda: self.app.open_entry_url(entry)))
            from .field_actions import add_double_click
            add_double_click(self.app, website, entry, "URL")
            fields.add(website)
        if entry.override_url:
            override = Adw.ActionRow(title=_tr("URL Override"), subtitle=GLib.markup_escape_text(entry.override_url))
            override.add_suffix(button("adw-external-link-symbolic", _tr('Open URL Override'), lambda: self.app.open_entry_url(entry, True)))
            fields.add(override)
        if entry.command_approved:
            permission = Adw.ActionRow(title=_tr("Command Approval"), subtitle=_tr("This entry can run a previously approved command"))
            permission.add_suffix(button("edit-delete-symbolic", _tr('Forget Command Approval'), lambda: self.app.run_job(
                lambda: self.app.vault.url_forget(entry), self.show_vault)))
            fields.add(permission)
        if entry.totp:
            fields.add(self.app.totp.row(entry))
        self.detail.append(fields)
        passkeys = Adw.PreferencesGroup(title=_tr("Passkey"))
        passkey = Adw.ActionRow(title=_tr("Passkey Details…") if entry.passkey else _tr("Import Passkey…"), activatable=True,
            subtitle=_tr("View, export or remove this passkey") if entry.passkey else _tr("Attach a passkey to this entry"))
        passkey.connect("activated", lambda *_: passkey_views.show_info(self.app, entry) if entry.passkey
                        else passkey_views.choose_import(self.app, entry))
        passkey.set_sensitive(entry.passkey or not entry.recycled)
        passkeys.add(passkey)
        self.detail.append(passkeys)
        ssh = Adw.PreferencesGroup(title=_tr("SSH Key"))
        settings = Adw.ActionRow(title=_tr("SSH Key Settings…"), activatable=True, subtitle=_tr("Configure an attached or external key"))
        settings.set_sensitive(not entry.recycled)
        settings.connect("activated", lambda *_: ssh_views.entry_settings(self.app, entry))
        ssh.add(settings)
        self.detail.append(ssh)
        auto_type = Adw.PreferencesGroup(title=_tr("Auto-Type"))
        settings = Adw.ActionRow(title=_tr("Auto-Type Settings…"), subtitle=_tr("Sequences and window associations"), activatable=True)
        settings.connect("activated", lambda *_: autotype_views.settings(self.app, entry=entry))
        auto_type.add(settings)
        type_entry = Adw.ActionRow(title=_tr("Type Entry…"), activatable=True, action_name="win.type-entry")
        menu = Gio.Menu()
        from .autotype_fields import TYPE_LABELS, COPY_LABELS, TYPES
        for name, (title, _sequence, _qt) in TYPES.items():
            menu.append(_tr(TYPE_LABELS[name]), "win.type-" + name)
        type_entry.add_suffix(Gtk.MenuButton(icon_name="view-more-symbolic", menu_model=menu,
                                            tooltip_text=_tr("Type Individual Fields"), valign=Gtk.Align.CENTER))
        auto_type.add(type_entry)
        self.type_status = Gtk.Label(label=self.app.type_fields.error, visible=bool(self.app.type_fields.error),
                                    xalign=0, wrap=True, css_classes=["error"])
        auto_type.add(self.type_status)
        self.detail.append(auto_type)
        from . import browser_options
        browser = Adw.PreferencesGroup(title=_tr("Browser Integration"))
        browser_row = Adw.ActionRow(title=_tr("Browser Settings…"), subtitle=_tr("Visibility, form submission and HTTP authentication"),
                                   activatable=True, sensitive=not entry.recycled and entry.addressable)
        browser_row.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
        browser_row.connect("activated", lambda *_: browser_options.settings(self.app, entry=entry))
        browser.add(browser_row)
        websites = Adw.ActionRow(title=_tr("Additional Websites…"), subtitle=_tr("Use this login on other websites"),
                                activatable=True, sensitive=not entry.recycled and entry.addressable)
        websites.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
        websites.connect("activated", lambda *_: browser_options.websites(self.app, entry))
        browser.add(websites)
        self.detail.append(browser)
        if entry.notes:
            self.detail.append(self.app.previews.field(entry, "Notes", _tr("Notes"), notes=True))
        custom = Adw.PreferencesGroup(title=_tr("Custom Attributes"))
        for name in entry.attributes:
            row = Adw.ActionRow(title=GLib.markup_escape_text(name), subtitle=_tr("Copy or edit this attribute"))
            row.add_suffix(button("edit-copy-symbolic", _trf("Copy {field}", field=name), lambda n=name: self.app.run_job(
                lambda: self.app.vault.attribute(entry, n), self.app.copy_entry)))
            row.add_suffix(button("document-edit-symbolic", _trf("Edit {field}", field=name), lambda n=name: self.app.edit_attribute(entry, n)))
            custom.add(row)
        custom_add = Adw.ActionRow(title=_tr("Add Custom Attribute…"), activatable=True)
        custom_add.connect("activated", lambda *_: self.app.edit_attribute(entry))
        custom.add(custom_add)
        self.detail.append(custom)
        otp_settings = Gtk.Button(label=_tr("Configure One-Time Password…"))
        otp_settings.connect("clicked", lambda *_: self.app.setup_totp(entry))
        otp_actions = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        otp_actions.append(otp_settings)
        if entry.totp:
            qr = Gtk.Button(label=_tr("Show Authenticator QR Code…"))
            qr.connect("clicked", lambda *_: self.app.totp.show_qr(entry))
            otp_actions.append(qr)
        self.detail.append(otp_actions)
        attachments = Adw.PreferencesGroup(title=_tr("Attachments"))
        for name in entry.attachments:
            row = Adw.ActionRow(title=GLib.markup_escape_text(name))
            row.add_suffix(button("document-save-symbolic", _tr('Save Attachment'), lambda n=name: self.app.choose_file(
                lambda dest: self.app.run_job(lambda: self.app.vault.export_attachment(entry, n, dest),
                                             lambda _: self.app.toast("Attachment saved")), save=True, name=Path(n).name)))
            row.add_suffix(button("user-trash-symbolic", _tr('Remove Attachment'), lambda n=name: self.app.confirm_change(
                "Remove Attachment?", n, "Remove", lambda: self.app.vault.remove_attachment(entry, n))))
            attachments.add(row)
        add = Adw.ActionRow(title=_tr("Add Attachment…"), activatable=True)
        add.add_prefix(Gtk.Image(icon_name="list-add-symbolic"))
        add.connect("activated", lambda *_: self.app.choose_file(lambda source: self.app.import_attachment(entry, source)))
        attachments.add(add)
        self.detail.append(attachments)
        from . import drag_drop
        drag_drop.attachments(self.app, attachments, entry)
        from . import property_views
        properties = Gtk.Button(label=_tr("Entry Properties…"))
        properties.connect("clicked", lambda *_: property_views.show(self.app, entry=entry.uuid))
        self.detail.append(properties)
        if entry.history_count:
            history = Gtk.Button(label=_ntrf('View History ({count} Version)', 'View History ({count} Versions)', entry.history_count))
            history.connect("clicked", lambda *_: self.app.show_history(entry))
            self.detail.append(history)
        actions = Gtk.Box(spacing=12)
        from . import entry_actions
        duplicate = Gtk.Button(label=_tr("Duplicate Entry…"), sensitive=entry.addressable and not entry.recycled)
        duplicate.connect("clicked", lambda *_: entry_actions.choose(self.app, [entry], "duplicate"))
        self.detail.append(duplicate)
        edit = Gtk.Button(label=_tr("Restore…") if entry.recycled else _tr("Edit Entry"), css_classes=["suggested-action"])
        def edit_or_restore(*_):
            if entry.recycled:
                from .trash_views import choose
                choose(self.app, "restore", entries=[entry])
            else:
                self.app.edit_entry(entry)
        edit.connect("clicked", edit_or_restore)
        move = Gtk.Button(label=_tr("Copy or Move…"))
        move.connect("clicked", lambda *_: self.app.move_entry(entry))
        permanent = entry.recycled or not self.snapshot.recycle_bin_enabled
        delete = button("user-trash-symbolic", _tr("Delete Permanently…") if permanent else _tr("Move to Recycle Bin…"),
                        lambda: self.app.delete_entry(entry))
        edit.set_sensitive(entry.addressable)
        move.set_sensitive(entry.addressable)
        delete.set_sensitive(entry.addressable)
        for widget in (edit, move, delete):
            actions.append(widget)
        self.detail.append(actions)
        if not entry.addressable:
            self.detail.append(Gtk.Label(label=_tr("This entry has an ambiguous path. Rename it in KeePassXC to enable actions here."),
                                         wrap=True, css_classes=["warning"]))

def main():
    from .app import Keyslot
    Gtk.init_check()
    application = None
    try:
        application = Keyslot()
        return application.run(sys.argv)
    except KeyboardInterrupt:
        # PyGObject has already quit the application and run its lock/cleanup hooks.
        return 130
    except VaultError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        if application is not None:
            from .command_line import restore_echo
            restore_echo(application)
