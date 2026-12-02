import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fastapi import HTTPException
from pydantic import ValidationError

from server.database.models import Technician, Ticket
from server.database.session import create_database
from server.routes.api import update_technician, update_ticket
from server.schemas import TechnicianUpdate, TicketUpdate
from server.services.technician_auth import hash_password, verify_password


class AdminEditingTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.engine, sessions = create_database(f"sqlite:///{Path(self.directory.name) / 'editing.db'}")
        self.session = sessions()
        self.request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(
            technician_sessions=Mock(), remote_consent=Mock(), screen_streams=Mock(), agent_connections=Mock())))
        self.request.app.state.remote_consent.cancel_principal.return_value = ['agent']
        self.operator = SimpleNamespace(id=0, username='admin')

    def tearDown(self):
        self.session.close()
        self.engine.dispose()
        self.directory.cleanup()

    def test_ticket_edit_persists_and_legacy_status_update_still_works(self):
        now = datetime.now(UTC)
        row = Ticket(title='Original', description='Original', status='open', priority='normal', created_at=now, updated_at=now)
        self.session.add(row)
        self.session.commit()
        payload = TicketUpdate(title='Editado', description='Nova descrição', status='resolved', priority='urgent')
        with patch('server.routes.api._technician', return_value=self.operator):
            update_ticket(row.id, self.request, payload=payload, authorization=None, session=self.session)
            self.session.expire_all()
            self.assertEqual((row.title, row.description, row.priority, row.status), ('Editado', 'Nova descrição', 'urgent', 'resolved'))
            update_ticket(row.id, self.request, status='closed', authorization=None, session=self.session)
            self.assertEqual(row.status, 'closed')

    def test_account_edit_password_revocation_and_reactivation(self):
        row = Technician(username='support', display_name='Original', password_hash=hash_password('original-password'), authorized=True, created_at=datetime.now(UTC))
        self.session.add(row)
        self.session.commit()
        with patch('server.routes.api._require_admin', return_value=self.operator):
            update_technician(row.id, TechnicianUpdate(display_name='Novo nome', password='replacement-password', authorized=False), self.request, None, self.session)
            self.assertTrue(verify_password('replacement-password', row.password_hash))
            self.assertFalse(row.authorized)
            self.request.app.state.technician_sessions.revoke_technician.assert_called_once_with(row.id)
            self.request.app.state.screen_streams.agent_disconnected.assert_called_once_with('agent')
            update_technician(row.id, TechnicianUpdate(display_name='Reativado', authorized=True), self.request, None, self.session)
            self.assertTrue(row.authorized)
            self.assertEqual(row.display_name, 'Reativado')
            self.assertTrue(verify_password('replacement-password', row.password_hash))

    def test_account_edit_requires_admin(self):
        with patch('server.routes.api._technician', return_value=SimpleNamespace(role='technician')):
            with self.assertRaises(HTTPException) as error:
                update_technician(1, TechnicianUpdate(display_name='Nome'), self.request, None, self.session)
            self.assertEqual(error.exception.status_code, 403)

    def test_invalid_password_and_self_revocation_leave_account_unchanged(self):
        row = Technician(username='admin', display_name='Admin', password_hash='unchanged', role='admin', authorized=True, created_at=datetime.now(UTC))
        self.session.add(row)
        self.session.commit()
        with patch('server.routes.api._require_admin', return_value=row):
            for payload in (TechnicianUpdate(display_name='Changed', password='short'), TechnicianUpdate(display_name='Changed', authorized=False)):
                with self.assertRaises(HTTPException) as error:
                    update_technician(row.id, payload, self.request, None, self.session)
                self.assertEqual(error.exception.status_code, 400)
                self.assertEqual(row.display_name, 'Admin')
                self.assertTrue(row.authorized)
                self.assertEqual(row.password_hash, 'unchanged')

    def test_invalid_ticket_fields_are_rejected(self):
        for changes in ({'title': ' '}, {'status': 'invalid'}, {'priority': 'invalid'}, {'description': '\x00'}):
            values = dict(title='Title', description='Description', status='open', priority='normal')
            values.update(changes)
            with self.assertRaises(ValidationError):
                TicketUpdate(**values)
