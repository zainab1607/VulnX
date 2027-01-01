"""Authentication routes: register, login, logout, and password recovery."""

import re

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy.exc import IntegrityError

from ..extensions import db
from ..models import Activity, User
from ..security import (
    clear_failed_logins,
    is_login_rate_limited,
    is_safe_redirect_url,
    record_failed_login,
    rotate_csrf_token,
)

auth_bp = Blueprint("auth", __name__)

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _log_auth_activity(user_id, action, description):
    entry = Activity(user_id=user_id, action=action, description=description)
    db.session.add(entry)


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("home"))

    form_data = {"full_name": "", "email": ""}
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        form_data = {"full_name": full_name, "email": email}

        error = None
        if len(full_name) < 2 or len(full_name) > 120:
            error = "Full name must be between 2 and 120 characters."
        elif not email or len(email) > 254 or not EMAIL_PATTERN.match(email):
            error = "Please enter a valid email address."
        elif len(password) < 8 or len(password) > 128:
            error = "Password must be between 8 and 128 characters."
        elif password != confirm_password:
            error = "Passwords do not match."
        elif User.query.filter_by(email=email).first() is not None:
            error = "An account with that email address already exists."

        if error:
            return render_template("auth/register.html", error=error, form_data=form_data), 400

        user = User(full_name=full_name, email=email, role="user")
        user.set_password(password)
        db.session.add(user)
        try:
            db.session.flush()
            _log_auth_activity(
                user.id,
                "User Registered",
                f"{user.full_name} created a VulnX account.",
            )
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return (
                render_template(
                    "auth/register.html",
                    error="An account with that email address already exists.",
                    form_data=form_data,
                ),
                400,
            )

        flash("Account created successfully. Please sign in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", form_data=form_data)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("home"))

    form_data = {"email": ""}
    next_url = request.args.get("next") or request.form.get("next") or ""

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        form_data = {"email": email}
        client_ip = request.remote_addr or "unknown"

        if is_login_rate_limited(client_ip, email):
            return (
                render_template(
                    "auth/login.html",
                    error="Too many failed sign-in attempts. Please wait a few minutes and try again.",
                    form_data=form_data,
                    next_url=next_url,
                ),
                429,
            )

        if not email or not password:
            return (
                render_template(
                    "auth/login.html",
                    error="Please enter both your email address and password.",
                    form_data=form_data,
                    next_url=next_url,
                ),
                400,
            )

        user = User.query.filter_by(email=email).first()
        if user is None or not user.check_password(password):
            record_failed_login(client_ip, email)
            return (
                render_template(
                    "auth/login.html",
                    error="Invalid email address or password.",
                    form_data=form_data,
                    next_url=next_url,
                ),
                401,
            )

        clear_failed_logins(client_ip, email)
        login_user(user)
        rotate_csrf_token()
        _log_auth_activity(user.id, "User Login", f"{user.full_name} signed in.")
        db.session.commit()

        flash(f"Welcome back, {user.full_name}.", "success")
        if is_safe_redirect_url(next_url):
            return redirect(next_url)
        return redirect(url_for("home"))

    return render_template("auth/login.html", form_data=form_data, next_url=next_url)


@auth_bp.post("/logout")
@login_required
def logout():
    user_id = current_user.id
    full_name = current_user.full_name
    _log_auth_activity(user_id, "User Logout", f"{full_name} signed out.")
    db.session.commit()
    logout_user()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    form_data = {"email": ""}
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        form_data = {"email": email}
        if not email or not EMAIL_PATTERN.match(email):
            return (
                render_template(
                    "auth/forgot_password.html",
                    error="Please enter a valid email address.",
                    form_data=form_data,
                ),
                400,
            )
        flash(
            "Password reset email is not configured in this local workspace. "
            "Contact an administrator if you need a reset.",
            "info",
        )
        return redirect(url_for("auth.login"))

    return render_template("auth/forgot_password.html", form_data=form_data)
