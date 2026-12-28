from pathlib import Path

import click
from flask import Flask, jsonify, render_template
from flask_login import current_user, login_required

from config import Config
from .dashboard_data import get_dashboard
from .extensions import db, login_manager
from .security import enforce_csrf, generate_csrf_token


def create_app(config_class=Config):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_class)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)

    db.init_app(app)
    login_manager.init_app(app)

    app.jinja_env.globals["csrf_token"] = generate_csrf_token
    app.before_request(enforce_csrf)

    from .routes.assessments import assessments_bp
    from .routes.assets import assets_bp
    from .routes.auth import auth_bp
    from .routes.findings import findings_bp
    from .routes.history import history_bp
    from .routes.reports import reports_bp
    from .routes.risk import risk_bp
    from .record_pages import records_ui

    app.register_blueprint(auth_bp)
    app.register_blueprint(assets_bp)
    app.register_blueprint(assessments_bp)
    app.register_blueprint(findings_bp)
    app.register_blueprint(risk_bp)
    app.register_blueprint(history_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(records_ui)

    # Import models so SQLAlchemy knows about their tables.
    from . import models

    @app.cli.command("init-db")
    def init_db():
        """Create missing database tables without dropping existing data."""
        db.create_all()
        click.echo("Database tables created successfully.")

    @app.route("/")
    def home():
        return render_template(
            "home.html",
            dashboard=get_dashboard(
                authenticated=current_user.is_authenticated,
                user=current_user,
            ),
        )

    @app.get("/api/dashboard/analytics")
    @login_required
    def api_dashboard_analytics():
        return jsonify(
            get_dashboard(
                authenticated=True,
                user=current_user,
            )
        )

    return app
