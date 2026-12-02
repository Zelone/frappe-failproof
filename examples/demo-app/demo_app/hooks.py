app_name = "demo_app"
app_title = "Demo App"
app_publisher = "Example"
app_description = "Deliberately flawed example"
app_email = "dev@example.org"
app_license = "MIT"

doc_events = {
    "*": {"on_update": "demo_app.events.audit"},
    "Task": {"on_update": "demo_app.events.on_task_update"},
}

scheduler_events = {"cron": {"* * * * *": ["demo_app.jobs.poll"]}}

override_doctype_class = {"Task": "demo_app.overrides.MyTask"}
