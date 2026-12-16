# ERC managed MCP — mandatory privacy policy

Applies to every managed Worker tool, ERP API Server Script, System Console snippet, report, test and generated output related to managed access. This is a fixed policy, not a per-user option. Do not modify the separate personal OAuth Worker.

- Use the authenticated ERP user's own permissions. Use permission-aware `frappe.get_list`/REST, never arbitrary SQL, `get_all`, permission bypass, or unrestricted System Console execution.
- Do not request as agent-visible columns, filter by arbitrary caller-supplied values, group into exposed identities, print, log, or return personal contact data (phone/mobile/email/address), Aadhaar/other government IDs, PAN, bank account numbers, IFSC, IBAN, payment card details, UPI IDs, passwords, tokens, other personal names/IDs or similar identifiers (except the explicit patient identity exception below). Check custom field labels/types/options too. Exclude notes, attachments, unrestricted text and non-approved identity-link fields.
- Explicit admin-approved exception: allow patient name, Patient primary key, patient ID and MRD/MRN/UHID/medical record number fields in permission-checked lists and reports. Do not treat these fields as permission to return phones, Aadhaar or financial identifiers. Exact patient IDs and their explicit aliases can be used as safe filters. Keep patient identities out of audit logs.
- Use only explicitly selected approved fields. Mask detected sensitive values completely as [REDACTED] or omit the field. Never echo SQL, raw metadata, upstream errors or credentials. Mask other personal primary keys; use opaque encrypted pagination cursors. Do not accept directly identifying filters except explicitly allowed patient IDs or names.
- Sensitive identifiers may be used internally by a fixed, permission-aware backend calculation (e.g. counting permitted Patient primary keys or a reviewed internal join). Never return protected identifiers or raw intermediate rows to an agent; the explicit patient identity exception applies only to selected permitted fields.
- Any new report/analytics tool must use reviewed permission-aware queries and an output allowlist, with synthetic regression tests covering privacy and permissions. Prefer aggregate results without individual identifiers. Unknown fields and unsafe output formats must fail closed.
- Never claim that heuristic masking guarantees anonymization; review local custom fields and re-identification risk before exposing new data types.
- Console scripts for admin verification must not print prohibited personal values. Approved patient identifiers may be printed only when needed and permission-checked. Example safe metadata-free business read (ERPNext v14, read only; respect actual current user):
  ```python
  rows = frappe.get_list("Sales Invoice", fields=["posting_date", "docstatus", "base_grand_total"], filters={"docstatus": 1}, limit_page_length=10)
  for row in rows:
      print({"posting_date": row.get("posting_date"), "docstatus": row.get("docstatus"), "base_grand_total": row.get("base_grand_total")})
  ```
  Review report-level permissions and data scope before using any output with an agent. Never expose the System Console as a managed tool.
