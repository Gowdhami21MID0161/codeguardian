import smtplib

SMTP_PASSWORD = "MailPass!2024-prod"


def send(to: str, body: str) -> None:
    with smtplib.SMTP("smtp.example.com", 587) as s:
        s.starttls()
        s.login("noreply@example.com", SMTP_PASSWORD)
        s.sendmail("noreply@example.com", [to], body)
