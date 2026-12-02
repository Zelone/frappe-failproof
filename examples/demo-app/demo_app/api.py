import frappe
import requests


@frappe.whitelist(allow_guest=True)
def export_everything(table, name):
    rows = frappe.get_all("Sample")                      # no limit
    for row in rows:
        frappe.get_doc("Sample", row.name).save()        # write in a loop, no commit or enqueue
        frappe.enqueue("demo_app.jobs.notify", name=row.name)  # one job per row
    frappe.db.sql(f"select * from `tab{table}` where name = '{name}'")  # SQL built by string formatting
    requests.get("https://api.example.org/hook")         # no timeout
    try:
        risky()
    except Exception:
        pass                                             # swallowed
    return rows


def recalculate_all(names):
    for name in names:
        doc = frappe.get_doc("Sample", name)   # database read in a loop
        doc.status = "Recalculated"
        doc.save()                             # write in a loop: one transaction, no commit, no queue
