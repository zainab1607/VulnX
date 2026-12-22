import os


class Config:
    # Set SECRET_KEY in the environment for persistent sessions.
    SECRET_KEY = os.environ.get('SECRET_KEY') or os.urandom(32)
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or 'sqlite:///vulnx.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
