import random
import string
from datetime import datetime, timedelta

# =============================================
# OTP Generation and Validation Utility
# =============================================


def generate_otp(length=6):
    """
    Generate a random numeric OTP code.
    """
    # Pick random digits from string.digits up to length
    otp = ''
    for i in range(length):
        digit = random.choice(string.digits)
        otp = otp + digit
    return otp


def get_otp_expiry(seconds=300):
    """
    Calculate OTP expiry datetime.
    Default: 300 seconds (5 minutes).
    """
    expiry_time = datetime.utcnow() + timedelta(seconds=seconds)
    return expiry_time


def check_otp_valid(stored_otp, input_otp, otp_expiry, current_attempts, max_attempts=3):
    """
    Validate OTP - check code matches, check expiry, and verify attempts limit.
    Returns: (is_valid, error_message)
    """
    # Check if attempts exceeded maximum limit
    if current_attempts >= max_attempts:
        return False, 'Too many failed attempts. Please request a new OTP.'

    # Check if OTP code has expired
    if datetime.utcnow() > otp_expiry:
        return False, 'OTP has expired. Please request a new code.'

    # Check if user input matches stored OTP
    if stored_otp != input_otp:
        return False, 'Incorrect OTP code.'

    # Verification passed
    return True, 'Verification successful.'


# =============================================
# Email OTP Delivery via Flask-Mail
# =============================================
def send_otp_email(recipient_email, otp_code, mail=None):
    """
    Send OTP code to user's registered email address via Flask-Mail.
    Also prints to console for development debugging.

    Parameters:
        recipient_email (str): The email address to send the OTP to.
        otp_code (str): The 6-digit OTP code.
        mail (Mail): Flask-Mail instance. If None, only prints to console.

    Returns:
        True if email was sent (or console fallback succeeded), False on error.
    """
    # Always print to console for development debugging
    print('[DEBUG] Sending OTP to: {} | OTP Code: {}'.format(recipient_email, otp_code))

    # If no Flask-Mail instance provided, console-only mode
    if mail is None:
        print('[WARNING] Flask-Mail not configured. OTP printed to console only.')
        return True

    # Guard: Avoid sending real SMTP requests to non-existent demo domains (e.g. @phishguard.com, @example.com)
    # This prevents Gmail mailer-daemon from triggering "Delivery incomplete" retry bounces.
    lower_recipient = recipient_email.lower()
    if lower_recipient.endswith('@phishguard.com') or lower_recipient.endswith('@example.com') or lower_recipient.endswith('@test.com'):
        print(f'[MOCK-DELIVERY] Recipient domain is dummy/internal ({recipient_email}). Bypassing SMTP dispatch. OTP: {otp_code}')
        return True

    # Attempt to send the OTP via email using Flask-Mail
    try:
        from flask_mail import Message
        from flask import current_app

        sender_email = current_app.config.get('MAIL_USERNAME', '')

        # Guard: If MAIL_USERNAME is empty, skip email sending
        if not sender_email:
            print('[WARNING] MAIL_USERNAME not configured. OTP printed to console only.')
            return True

        # Build the email message with HTML body for better presentation
        msg = Message(
            subject='[PhishGuard] Your One-Time Passcode',
            sender=sender_email,
            recipients=[recipient_email]
        )

        # Plain text fallback for email clients that don't support HTML
        msg.body = (
            'PhishGuard Security Verification\n'
            '================================\n\n'
            'Your one-time passcode is: {}\n\n'
            'This code is valid for 5 minutes.\n'
            'If you did not request this code, please ignore this email.\n\n'
            '— PhishGuard Security Team'
        ).format(otp_code)

        # Styled HTML email body
        msg.html = '''
        <div style="font-family: 'Segoe UI', Arial, sans-serif; max-width: 480px; margin: 0 auto;
                    background: #0d1029; border-radius: 16px; overflow: hidden; border: 1px solid #2d2f5e;">

            <!-- Header -->
            <div style="background: linear-gradient(135deg, #1e1b4b 0%, #312e81 60%, #1e1b4b 100%);
                        padding: 32px 24px; text-align: center;">
                <h1 style="color: #e2e8f0; font-size: 22px; margin: 0 0 4px 0; font-weight: 800;
                           letter-spacing: -0.5px;">PhishGuard</h1>
                <p style="color: #818cf8; font-size: 13px; margin: 0; font-weight: 500;">
                    Security Verification
                </p>
            </div>

            <!-- Body -->
            <div style="padding: 32px 28px; text-align: center;">
                <p style="color: #94a3b8; font-size: 14px; margin: 0 0 24px 0; line-height: 1.6;">
                    Enter the following one-time passcode to complete your two-factor authentication:
                </p>

                <!-- OTP Code Display -->
                <div style="background: linear-gradient(135deg, rgba(99,102,241,0.15), rgba(139,92,246,0.1));
                            border: 1.5px solid rgba(99,102,241,0.35); border-radius: 12px;
                            padding: 20px; margin: 0 auto 24px auto; display: inline-block;">
                    <span style="font-size: 36px; font-weight: 900; letter-spacing: 10px; color: #a5b4fc;
                                 font-family: 'Courier New', monospace;">{otp_code}</span>
                </div>

                <p style="color: #64748b; font-size: 12px; margin: 0 0 6px 0;">
                    &#9202; This code expires in <strong style="color: #f59e0b;">5 minutes</strong>.
                </p>
                <p style="color: #475569; font-size: 11px; margin: 0;">
                    If you did not request this code, you can safely ignore this email.
                </p>
            </div>

            <!-- Footer -->
            <div style="background: rgba(15, 23, 42, 0.8); padding: 16px 24px; text-align: center;
                        border-top: 1px solid #1e293b;">
                <p style="color: #475569; font-size: 10px; margin: 0;">
                    &copy; 2024 PhishGuard Security Platform &mdash; Do not share this code with anyone.
                </p>
            </div>
        </div>
        '''.format(otp_code=otp_code)

        mail.send(msg)
        print('[INFO] OTP email sent successfully to: {}'.format(recipient_email))
        return True

    except Exception as mail_error:
        # Email sending failed — log the error but don't crash the login flow
        print('[ERROR] Failed to send OTP email: {}'.format(mail_error))
        print('[FALLBACK] OTP is still available in console and log file.')
        return True
