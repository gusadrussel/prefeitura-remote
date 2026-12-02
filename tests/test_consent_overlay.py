import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from agent.consent import ConsentController


class FakeWidget:
    def __init__(self, parent=None, **options):
        self.parent = parent
        self.options = options
        self.children = []
        self.destroyed = False
        self.visible = False
        if parent is not None:
            parent.children.append(self)

    def pack(self, **kwargs):
        self.visible = True

    def pack_forget(self):
        self.visible = False

    def config(self, **options):
        self.options.update(options)

    def destroy(self):
        self.destroyed = True
        if self.parent is not None:
            self.parent.children.remove(self)

    def winfo_children(self):
        return list(self.children)

    def descendants(self):
        return [child for item in self.children for child in (item, *item.descendants())]


class FakeRoot(FakeWidget):
    def __init__(self, script):
        super().__init__()
        self.script = script
        self.attributes_seen = {}
        self.geometries = []
        self.callbacks = []

    def overrideredirect(self, value):
        self.borderless = value

    def attributes(self, name, value):
        self.attributes_seen[name] = value

    def configure(self, **kwargs):
        self.config(**kwargs)

    def update_idletasks(self):
        pass

    def winfo_screenwidth(self):
        return 1920

    def winfo_reqheight(self):
        return 0

    def winfo_reqwidth(self):
        return 0

    def geometry(self, value):
        self.geometries.append(value)

    def protocol(self, name, callback):
        pass

    def after(self, delay, callback):
        self.callbacks.append(callback)

    def run_next(self):
        self.callbacks.pop(0)()

    def mainloop(self):
        self.script(self)


class ConsentOverlayTests(unittest.TestCase):
    def make_controller(self, mode):
        controller = ConsentController()
        with patch("agent.consent.threading.Thread.start"):
            self.assertTrue(controller.request("request-id", "Técnica", mode, "PC", 60))
        return controller

    @staticmethod
    def button(root, text):
        return next(widget for widget in root.descendants()
                    if widget.options.get("text") == text and "command" in widget.options)

    def exercise_overlay(self, mode, *, exit_mode="button"):
        controller = self.make_controller(mode)
        observations = {}

        def interact(root):
            observations["topmost"] = root.attributes_seen.get("-topmost")
            observations["initial_geometry"] = root.geometries[-1]
            self.button(root, "Aceitar acesso").options["command"]()
            observations["accepted_geometry"] = root.geometries[-1]
            observations["waiting_text"] = [widget.options.get("text", "") for widget in root.descendants()
                                            if widget.visible]
            observations["waiting_stop_button"] = self.button(root, "Encerrar acesso").visible
            observations["activated"] = controller.activate("request-id")
            root.run_next()
            observations["active_text"] = [widget.options.get("text", "") for widget in root.descendants()
                                           if widget.visible]
            observations["active_geometry"] = root.geometries[-1]
            observations["active_stop_button"] = self.button(root, "Encerrar acesso").visible
            if exit_mode == "button":
                self.button(root, "Encerrar acesso").options["command"]()
                observations["destroyed_by_button"] = root.destroyed
            elif exit_mode == "exception":
                raise RuntimeError("unexpected Tk failure")

        root = FakeRoot(interact)
        fake_tk = SimpleNamespace(Tk=lambda: root, Frame=FakeWidget, Label=FakeWidget, Button=FakeWidget)
        with patch.dict(sys.modules, {"tkinter": fake_tk}):
            controller._show_consent("request-id", "Técnica", mode, "PC", 60)
        self.assertTrue(observations["topmost"])
        self.assertTrue(observations["activated"])
        self.assertIn("Aguardando confirmação do canal", observations["waiting_text"])
        self.assertIn("Você autorizou esta solicitação. Pode cancelar a qualquer momento.", observations["waiting_text"])
        self.assertTrue(observations["waiting_stop_button"])
        expected = "Controle autorizado" if mode == "control" else "Visualização autorizada"
        self.assertTrue(any(expected in text for text in observations["active_text"]))
        self.assertNotIn("Você autorizou esta solicitação. Pode cancelar a qualquer momento.", observations["active_text"])
        self.assertTrue(observations["active_stop_button"])
        height = lambda geometry: int(geometry.split("x", 1)[1].split("+", 1)[0])
        self.assertLess(height(observations["active_geometry"]), height(observations["accepted_geometry"]))
        if exit_mode == "button":
            self.assertTrue(observations["destroyed_by_button"])
        self.assertFalse(controller.is_active(mode))
        events = []
        while event := controller.poll():
            events.append((event.kind, event.request_id))
        self.assertIn(("accept", "request-id"), events)
        self.assertIn(("user_stop", "request-id"), events)
        return observations

    def test_active_overlay_is_visible_and_button_ends_access(self):
        for mode in ("view", "control"):
            with self.subTest(mode=mode):
                self.exercise_overlay(mode)

    def test_unexpected_overlay_exit_stops_active_access(self):
        for mode in ("view", "control"):
            for exit_mode in ("return", "exception"):
                with self.subTest(mode=mode, exit_mode=exit_mode):
                    self.exercise_overlay(mode, exit_mode=exit_mode)

    def test_failure_to_create_window_rejects_access(self):
        controller = self.make_controller("view")
        def unavailable():
            raise RuntimeError("GUI unavailable")
        with patch.dict(sys.modules, {"tkinter": SimpleNamespace(Tk=unavailable)}):
            controller._show_consent("request-id", "Técnica", "view", "PC", 60)
        event = controller.poll()
        self.assertEqual((event.kind, event.request_id), ("reject", "request-id"))
        self.assertFalse(controller.is_active("view"))


if __name__ == "__main__":
    unittest.main()
