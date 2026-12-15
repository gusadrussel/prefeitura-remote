import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from agent.client_app import ClientApp


class FakeWidget:
    def __init__(self, parent=None, **options):
        self.children = []
        self.options = options
        if parent is not None:
            parent.children.append(self)

    def pack(self, **kwargs):
        pass

    def config(self, **options):
        self.options.update(options)

    configure = config

    def cget(self, key):
        return self.options.get(key)

    def bind(self, event, callback):
        pass

    def descendants(self):
        return [child for item in self.children for child in (item, *item.descendants())]


class FakeRoot(FakeWidget):
    def __init__(self, script):
        super().__init__()
        self.script = script
        self.callbacks = []
        self.bindings = {}
        self.protocols = {}
        self.visible = True
        self.withdraw_count = self.iconify_count = self.deiconify_count = 0

    def title(self, value): pass
    def geometry(self, value): pass
    def minsize(self, width, height): pass
    def iconbitmap(self, **kwargs): pass
    def lift(self): pass
    def destroy(self): pass
    def quit(self): pass

    def protocol(self, name, callback):
        self.protocols[name] = callback

    def bind(self, event, callback):
        self.bindings[event] = callback

    def after(self, delay, callback):
        self.callbacks.append(callback)

    def after_idle(self, callback):
        callback()

    def run_poll(self):
        self.callbacks.pop(0)()

    def unmap(self):
        self.visible = False
        self.bindings["<Unmap>"](SimpleNamespace(widget=self))

    def iconify(self):
        self.iconify_count += 1
        self.unmap()

    def withdraw(self):
        self.withdraw_count += 1
        self.unmap()

    def deiconify(self):
        self.deiconify_count += 1
        self.visible = True

    def mainloop(self):
        self.script(self)


class FakeBooleanVar:
    def __init__(self, root, value):
        self.value = value

    def get(self):
        return self.value


class ClientWindowTests(unittest.TestCase):
    def run_window(self, script, *, tray_available=True, monitor=None):
        root = FakeRoot(script)
        app = ClientApp("test-agent", "https://example.invalid")
        if monitor:
            app.set_update_monitor(monitor)
        tray = Mock()
        menu = []

        def make_tray(root, icon, items):
            if not tray_available:
                raise OSError("tray unavailable")
            menu.append(items)
            return tray

        fake_tk = SimpleNamespace(
            Tk=lambda: root, Frame=FakeWidget, Label=FakeWidget, Button=FakeWidget,
            Checkbutton=FakeWidget, Entry=FakeWidget, Text=FakeWidget,
            BooleanVar=FakeBooleanVar, messagebox=SimpleNamespace(askyesno=Mock(return_value=False),
                                                                 showinfo=Mock(), showerror=Mock()),
        )
        # No real window, taskbar icon or user interaction is needed.
        with patch.dict(sys.modules, {"tkinter": fake_tk, "agent.windows_tray": SimpleNamespace(WindowsTray=make_tray)}), \
             patch("agent.client_app.sys.platform", "win32"), \
             patch("agent.client_app.icon_path", return_value=SimpleNamespace(is_file=lambda: False)):
            self.app, self.root, self.menu, self.messagebox = app, root, menu, fake_tk.messagebox
            app._run_window({})
        return app

    def end_button(self, root):
        return next(widget for widget in root.descendants()
                    if widget.cget("text") == "Encerrar sessão" and "command" in widget.options)

    def test_active_session_can_minimize_and_end_from_tray(self):
        def interact(root):
            self.app.session_status("Visualização remota ativa", active=True)
            root.run_poll()
            self.assertEqual(self.end_button(root).cget("state"), "normal")
            self.assertEqual(root.deiconify_count, 0)
            root.iconify()
            self.assertFalse(root.visible)
            root.protocols["WM_DELETE_WINDOW"]()
            self.assertEqual(root.withdraw_count, 1)
            self.assertFalse(self.app.closed.is_set())
            end = dict(self.menu[0]())["Encerrar sessão"]
            self.assertTrue(callable(end))
            end()
            self.assertTrue(self.app.end_session.is_set())
            self.assertEqual(self.end_button(root).cget("state"), "disabled")
            self.assertIsNone(dict(self.menu[0]())["Encerrar sessão"])

        self.run_window(interact)

    def test_active_session_without_tray_can_minimize(self):
        def interact(root):
            self.app.session_status("Controle remoto ativo", active=True)
            root.run_poll()
            root.protocols["WM_DELETE_WINDOW"]()
            self.assertEqual(root.iconify_count, 1)
            self.assertFalse(root.visible)
            self.end_button(root).options["command"]()
            self.assertTrue(self.app.end_session.is_set())

        self.run_window(interact, tray_available=False)

    def test_pending_request_stays_visible_and_can_end_active_session(self):
        def interact(root):
            self.app.session_status("Visualização remota ativa", active=True)
            self.app.request_status(True)
            root.run_poll()
            root.iconify()
            self.assertTrue(root.visible)
            root.protocols["WM_DELETE_WINDOW"]()
            self.assertTrue(root.visible)
            self.assertEqual(root.withdraw_count, 0)
            self.end_button(root).options["command"]()
            self.assertTrue(self.app.end_session.is_set())

        self.run_window(interact)

    def test_unconfirmed_stop_warning_remains_visible_when_exit_is_cancelled(self):
        def interact(root):
            self.app.control_stop_unconfirmed()
            root.run_poll()
            root.iconify()
            self.assertTrue(root.visible)
            root.protocols["WM_DELETE_WINDOW"]()
            self.messagebox.askyesno.assert_called_once()
            self.assertTrue(root.visible)
            self.assertFalse(self.app.closed.is_set())
            self.assertFalse(self.app._shutdown.is_set())
            self.assertTrue(any(widget.cget("text") == "Encerramento do controle não confirmado"
                                for widget in root.descendants()))

        self.run_window(interact)

    def test_verified_download_is_shown_as_not_installed(self):
        monitor = Mock()
        monitor.snapshot.return_value = {"automatic": True, "latest_version": "1.6.0",
                                         "status": "staged", "history": []}

        def interact(root):
            root.run_poll()
            texts = [widget.cget("text") for widget in root.descendants()]
            self.assertTrue(any(isinstance(text, str) and "1.6.0" in text
                                and "instalação indisponível" in text for text in texts))
            self.messagebox.showinfo.assert_called_once()
            history = next(widget for widget in root.descendants() if widget.cget("text") == "Histórico")
            history.options["command"]()
            self.assertEqual(self.messagebox.showinfo.call_count, 2)

        self.run_window(interact, monitor=monitor)


if __name__ == "__main__":
    unittest.main()
