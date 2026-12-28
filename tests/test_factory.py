"""Check the application factory and its isolated configuration."""


def test_factory_creates_testing_app(app):
    assert app.testing
    assert app.config["SQLALCHEMY_DATABASE_URI"] == "sqlite:///:memory:"


def test_factory_registers_records_blueprint(app):
    assert "records_ui" in app.blueprints
