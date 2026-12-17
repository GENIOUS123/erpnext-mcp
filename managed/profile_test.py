"""Synthetic test of dedicated profile script; not a Frappe safe_exec test."""
from pathlib import Path
from types import SimpleNamespace
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "erpnext/server_scripts/erp_mcp_managed_table_profile.py"

class Meta:
    issingle = istable = False
    def get(self, field): return False
    def get_field(self, field):
        if field == "event_date": return SimpleNamespace(fieldtype="Date", permlevel=0, hidden=0)
        return None

class Frappe:
    def __init__(self, dt, denied=False, partial=False):
        self.form_dict = {"doctype":dt,"date_field":"event_date","equals_fields":"docstatus"}
        self.response = {}
        self.denied, self.partial = denied, partial
        self.db = SimpleNamespace(sql=self.sql)
        self.queries = []
    def throw(self, msg): raise ValueError(msg)
    def get_meta(self, dt): return Meta()
    def get_list(self, dt, **kwargs):
        if self.denied: raise PermissionError()
        assert kwargs == {"fields":["name"],"limit_page_length":1}
        return []
    def sql(self, query, args, as_dict):
        assert args == ("tab"+self.form_dict["doctype"],)
        self.queries.append(query)
        if "TABLES" in query: return [{"TABLE_ROWS":50}]
        return [{"INDEX_NAME":"test","COLUMN_NAME":"docstatus","SEQ_IN_INDEX":1,"SUB_PART":1 if self.partial else None},{"INDEX_NAME":"test","COLUMN_NAME":"event_date","SEQ_IN_INDEX":2,"SUB_PART":None}]
    def run(self): exec(compile(SCRIPT.read_text(),str(SCRIPT),"exec"),{"frappe":self})

class Tests(unittest.TestCase):
    def test_allowed(self):
        for dt in ("Camp Event Details","Sales Order","Opportunity","Business Unit","Item","Stock Ledger Entry","New Business DocType"):
            f=Frappe(dt);f.run()
            self.assertEqual(f.response["message"]["indexes"],[{"columns":["docstatus","event_date"]}])
            self.assertEqual(len(f.queries),2)
    def test_permission(self):
        f=Frappe("Sales Order",denied=True)
        with self.assertRaises(PermissionError): f.run()
        self.assertFalse(f.queries)
    def test_protection(self):
        for dt in ("Bank Account","Server Script","User","Has Role","User Permission","Role Profile","Access Log","Sales Order`"):
            f=Frappe(dt)
            with self.assertRaises(ValueError): f.run()
            self.assertFalse(f.queries)
    def test_partial_index(self):
        f=Frappe("Sales Order",partial=True);f.run()
        self.assertEqual(f.response["message"]["indexes"],[])
    def test_missing_leading_equality(self):
        f=Frappe("Sales Order");f.form_dict["equals_fields"]="";f.run()
        self.assertEqual(f.response["message"]["indexes"],[])
if __name__=="__main__": unittest.main()
