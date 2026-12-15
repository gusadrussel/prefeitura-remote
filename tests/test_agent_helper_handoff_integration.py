"""Exercise the agent/worker handoff with simulated Windows boundaries.

No Windows task, elevated process, ACL, real service or installed binary is used.
"""
from contextlib import contextmanager
from pathlib import Path
from threading import Event, Lock
from time import monotonic, sleep
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from agent.agent import _run
from agent.update_handoff import UpdateHandoff
from agent import update_helper


class AgentHelperIntegrationTests(unittest.TestCase):
    def test_handoff_commits_before_agent_exit_and_worker_waits_for_cleanup(self):
        ready, accepted, committed, agent_stopped, recovered = (Event() for _ in range(5))
        execution_lock = Lock()
        trace = []
        saved = {}

        class Journal:
            directory = Path('synthetic-protected')

            def load(self):
                return None

        class State:
            def load(self):
                return dict(saved) if saved else None

            def save(self, value):
                saved.clear()
                saved.update(value)
                trace.append('durable_handoff')

        @contextmanager
        def supervisor_lock(_security):
            with execution_lock:
                yield

        @contextmanager
        def handshake(_security, _sid, before_commit):
            ready.set()
            if not accepted.wait(3):
                raise TimeoutError('simulated missing acceptance')
            before_commit()
            committed.set()
            yield

        def update(**_kwargs):
            if not agent_stopped.wait(3):
                raise TimeoutError('agent cleanup did not finish')
            trace.append('update_after_cleanup')

        def supervise(_security):
            if not saved.get('pending'):
                raise AssertionError('handoff was not durably recorded')
            trace.append('supervisor')
            recovered.set()

        class Boundary:
            def accept_if_ready(self):
                if not ready.is_set():
                    return False
                accepted.set()
                return committed.wait(2)

            def launch(self):
                return update_helper.main([]) == 0

        monitor = Mock()
        monitor.snapshot.return_value = {'automatic': True, 'status': 'staged'}
        monitor.handoff_ready.return_value = True
        handoff = UpdateHandoff(monitor, Boundary())
        config = SimpleNamespace(server_url='https://synthetic.invalid', token='synthetic',
                                 individual_credential=True, interval_seconds=300,
                                 machine_id_file=Path('unused'), enrollment_token=None,
                                 provisioned_agent_id='synthetic')
        security = Mock()
        security.context.return_value = {'elevated': True, 'sid': 'S-1-5-18', 'session': 0}

        def websocket(*_args, update_handoff, **_kwargs):
            deadline = monotonic() + 5
            while monotonic() < deadline:
                if update_handoff():
                    trace.append('agent_ack')
                    return True
                sleep(.01)
            raise AssertionError('handoff was not committed')

        def stop_client():
            trace.append('agent_cleanup')
            agent_stopped.set()

        with patch.object(update_helper.sys, 'frozen', True, create=True), \
             patch('agent.agent.ClientApp') as ui, \
             patch('agent.update_integration.managed_update_monitor', return_value=monitor), \
             patch('agent.agent.collect_inventory', return_value={'system': {'hostname': 'SYNTHETIC'}}), \
             patch('agent.agent.send_inventory', return_value=None), \
             patch('agent.agent.run_websocket_session', side_effect=websocket), \
             patch('agent.update_helper.WindowsSecurity', return_value=security), \
             patch('agent.update_helper._check_bundle'), \
             patch('agent.update_helper.verify_install', return_value={'authorized_sid': 'sid'}), \
             patch('agent.update_helper._hash', return_value='a' * 64), \
             patch('agent.update_helper._supervisor_mutex', supervisor_lock), \
             patch('agent.update_helper._ready_handshake', handshake), \
             patch('agent.update_helper.ProtectedJournal', return_value=Journal()), \
             patch('agent.update_helper.ProtectedRecoveryState', return_value=State()), \
             patch('agent.update_helper.WindowsBinaryBackend'), \
             patch('agent.update_helper.InteractiveSession'), \
             patch('agent.update_helper.run_binary_update', side_effect=update), \
             patch('agent.update_helper._supervise_recovery', side_effect=supervise):
            ui.return_value.closed.is_set.return_value = False
            ui.return_value.start.return_value = True
            ui.return_value.stop.side_effect = stop_client
            self.assertEqual(_run(config_override=config, update_handoff_factory=lambda _monitor: handoff), 0)
            self.assertTrue(recovered.wait(5))
            handoff._worker.join(timeout=2)

        self.assertEqual(trace, ['durable_handoff', 'agent_ack', 'agent_cleanup',
                                 'update_after_cleanup', 'supervisor'])
        self.assertEqual(saved['baseline'], 'a' * 64)


if __name__ == '__main__':
    unittest.main()
