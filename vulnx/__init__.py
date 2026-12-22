from pathlib import Path

import click
from flask import Flask, render_template

from config import Config
from .extensions import db, login_manager
from .dashboard_data import sample_dashboard


def create_app(config_class=Config):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_class)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)

    db.init_app(app)
    login_manager.init_app(app)

    # Import models so SQLAlchemy knows about their tables.
    from . import models

    @app.cli.command("init-db")
    def init_db():
        """Create missing database tables without dropping existing data."""
        db.create_all()
        click.echo("Database tables created successfully.")

    @app.route("/")
    def home():
        return render_template("home.html", dashboard=sample_dashboard())

    @app.get("/login")
    def login():
        return render_template("auth/login.html")

    @app.get("/register")
    def register():
        return render_template("auth/register.html")

    @app.get("/forgot-password")
    def forgot_password():
        return render_template("auth/forgot_password.html")

    return app
