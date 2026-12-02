import frappe


def audit(doc, method=None):
    pass


def on_task_update(doc, method=None):
    doc.db_set("status", "Open")
    frappe.db.commit()  # breaks on Frappe v16: document hooks may not commit
