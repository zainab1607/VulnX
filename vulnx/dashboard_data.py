"""Sample dashboard data for the frontend demonstration."""


def sample_dashboard():
    projects = [
        {"name": "Campus Portal", "owner": "Ayesha Khan", "status": "Active"},
        {"name": "Library Catalogue", "owner": "Ali Raza", "status": "Active"},
        {"name": "Event Planner", "owner": "Sara Ahmed", "status": "Completed"},
        {"name": "Student Directory", "owner": "Hamza Malik", "status": "In review"},
        {"name": "Course Planner", "owner": "Noor Ali", "status": "Active"},
        {"name": "Resource Hub", "owner": "Areeba Shah", "status": "Completed"},
    ]
    activity = [
        {"title": "Campus Portal updated", "person": "Ayesha Khan", "time": "Today, 10:42 AM", "kind": "Update"},
        {"title": "Event Planner completed", "person": "Sara Ahmed", "time": "Today, 9:15 AM", "kind": "Completed"},
        {"title": "Student Directory reviewed", "person": "Hamza Malik", "time": "Yesterday", "kind": "Review"},
        {"title": "Library Catalogue updated", "person": "Ali Raza", "time": "Yesterday", "kind": "Update"},
    ]
    return {
        "metrics": [
            {"label": "Total projects", "value": 12, "detail": "Across the workspace", "icon": "projects"},
            {"label": "Total tasks", "value": 48, "detail": "All project tasks", "icon": "tasks"},
            {"label": "Active members", "value": 8, "detail": "Workspace contributors", "icon": "members"},
            {"label": "Completed tasks", "value": 31, "detail": "64.6% of all tasks", "icon": "completed"},
        ],
        "projects": projects,
        "activity": activity,
        "weekly": {"labels": ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
                   "values": [2, 3, 1, 4, 2, 2, 1]},
        "monthly": {"labels": ["Week 1", "Week 2", "Week 3", "Week 4"],
                    "values": [6, 8, 7, 10]},
        "status": [{"label": "Completed", "value": 31, "color": "#67d9ec"},
                   {"label": "In progress", "value": 12, "color": "#9e91fa"},
                   {"label": "To do", "value": 5, "color": "#70819e"}],
    }
