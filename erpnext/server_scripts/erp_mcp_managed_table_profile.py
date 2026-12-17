# Frappe v14 API Server Script: erp_mcp_managed_table_profile
# Allow Guest: OFF. Install separately; leave personal MCP endpoint unchanged.
# Only parameterized information_schema SELECTs; no business-row SQL.
dt = str(frappe.form_dict.get("doctype") or "")
date_field = str(frappe.form_dict.get("date_field") or "creation")
equals_fields = [f for f in str(frappe.form_dict.get("equals_fields") or "").split(",") if f]
if len(equals_fields) > 4 or any(len(f) > 80 for f in equals_fields):
    frappe.throw("Invalid index prefix")
if not dt or len(dt) > 80 or not dt[0].isalpha() or not dt.replace(" ", "").replace("_", "").replace("-", "").isalnum():
    frappe.throw("Invalid DocType")
normalized = dt.lower().replace(" ", "").replace("_", "").replace("-", "")
if normalized in ["user", "role", "version", "comment", "file", "doctype"]:
    frappe.throw("Protected DocType")
for word in ["password", "credential", "secret", "token", "oauth", "session", "auth", "apikey", "privatekey", "accesskey", "script", "webhook", "integrationrequest", "errorlog", "activitylog", "accesslog", "viewlog", "routehistory", "preparedreport", "scheduledjoblog", "rqjob", "patchlog", "notificationlog", "energypointlog", "communication", "emailaccount", "emailqueue", "smssettings", "systemsettings", "globaldefaults", "cloudstorage", "backup", "paymentgateway", "sociallogin", "bankaccount", "paymentcard", "creditcard", "debitcard", "contact", "address", "identitydocument", "aadhaar", "aadhar", "adhar", "abha", "kyc", "hasrole", "userpermission", "roleprofile", "moduleprofile", "usertype", "usergroup", "dataimport", "dataexport", "customfield", "propertysetter", "connectedapp", "tokencache", "patientmedicalrecord", "clinicalnote", "patienthistory", "vitalsigns", "labtest"]:
    if word in normalized:
        frappe.throw("Protected DocType")
meta = frappe.get_meta(dt)
if meta.issingle or meta.istable or meta.get("is_virtual"):
    frappe.throw("Unsupported DocType")
# Permission-aware probe must succeed even if it returns no matching rows.
frappe.get_list(dt, fields=["name"], limit_page_length=1)
if date_field not in ["creation", "modified"]:
    field = meta.get_field(date_field)
    if not field or field.fieldtype not in ["Date", "Datetime"] or field.permlevel or field.hidden:
        frappe.throw("Unsupported date field")
# Only expose prefixes for the requested date, not arbitrary index metadata.
table = "tab" + dt
tables = frappe.db.sql(
    "SELECT TABLE_ROWS FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s LIMIT 1",
    (table,), as_dict=True)
if not tables:
    frappe.throw("Table metadata unavailable")
rows = frappe.db.sql(
    "SELECT INDEX_NAME, COLUMN_NAME, SEQ_IN_INDEX, SUB_PART FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND INDEX_TYPE='BTREE' ORDER BY INDEX_NAME, SEQ_IN_INDEX",
    (table,), as_dict=True)
indexes = {}
for row in rows:
    name = row.get("INDEX_NAME")
    if name not in indexes:
        indexes[name] = []
    indexes[name].append(row.get("COLUMN_NAME") if row.get("SUB_PART") is None else None)
eligible = []
for name in indexes:
    cols = indexes[name]
    if date_field in cols:
        prefix = cols[:cols.index(date_field)+1]
        # Do not expose raw index names or restricted fields.
        allowed = all(c in equals_fields for c in prefix[:-1])
        for col in prefix:
            if col is None:
                allowed = False
                continue
            if col not in ["name", "creation", "modified", "docstatus", "idx"]:
                f = meta.get_field(col)
                if not f or f.permlevel or f.hidden or f.fieldtype not in ["Date", "Datetime", "Select", "Check", "Int", "Link", "Data"]:
                    allowed = False
        if allowed:
            eligible.append({"columns": prefix})
frappe.response["message"] = {"doctype": dt, "approximate_rows": int(tables[0].get("TABLE_ROWS") or 0), "indexes": eligible}
