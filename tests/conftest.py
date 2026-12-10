"""Shared pytest fixtures for the PhishLens test suite."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from phishlens.ingest import EmailData  # noqa: E402
from phishlens.model import PhishModel  # noqa: E402


@pytest.fixture(scope="session")
def model():
    m = PhishModel.load()
    assert m is not None, "pre-trained model artifact is missing"
    return m


@pytest.fixture
def phish_email():
    return EmailData(
        source="raw",
        headers={"From": "PayPal Support <support@paypa1-secure.top>",
                 "To": "victim@example.com",
                 "Subject": "Urgent! Verify Your Account",
                 "Reply-To": "recovery@qq9873.tk",
                 "Return-Path": "<bounce@mail.qq9873.tk>"},
        body_text=("Your account will be suspended within 24 hours. "
                   "Click here immediately to verify your password. "
                   "http://192.0.2.1/login"),
    )


@pytest.fixture
def legit_email():
    return EmailData(
        source="raw",
        headers={"From": "Turki Salman <turki@university.edu.sa>",
                 "To": "class@example.com",
                 "Subject": "Midterm study guide - final version"},
        body_text=("Hi everyone, the study guide covers OLTP vs OLAP and "
                   "the data lake layers. Review it before Thursday."),
    )
