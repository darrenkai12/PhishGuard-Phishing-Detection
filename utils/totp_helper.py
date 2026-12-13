import pyotp
import qrcode
import io
import base64

# =============================================
# TOTP (Google Authenticator) Utility Module
# =============================================


def generate_totp_secret():
    """
    Generate a cryptographically secure random Base32 secret key.
    This secret is shared between the server and the user's Authenticator app.
    Returns: A 32-character Base32 encoded string (e.g., 'JBSWY3DPEHPK3PXP...')
    """
    secret = pyotp.random_base32()
    return secret


def get_totp_provisioning_uri(secret, user_email, issuer_name='PhishGuard'):
    """
    Generate the otpauth:// URI used by Authenticator apps to import the secret.
    This URI is encoded into a QR code for the user to scan.

    Parameters:
        secret (str): The Base32 encoded TOTP secret key.
        user_email (str): The user's email address (displayed in the Authenticator app).
        issuer_name (str): The service name shown in the Authenticator app.

    Returns:
        A string like 'otpauth://totp/PhishGuard:user@email.com?secret=...&issuer=PhishGuard'
    """
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=user_email, issuer_name=issuer_name)
    return uri


def verify_totp_code(secret, user_input_code):
    """
    Verify a 6-digit TOTP code entered by the user against the shared secret.
    Uses a ±1 window (valid_window=1) to allow for minor clock drift between
    the server and the user's phone (±30 seconds tolerance).

    Parameters:
        secret (str): The Base32 encoded TOTP secret stored in the database.
        user_input_code (str): The 6-digit code the user entered.

    Returns:
        True if the code is valid, False otherwise.
    """
    totp = pyotp.TOTP(secret)
    is_valid = totp.verify(user_input_code, valid_window=1)
    return is_valid


def generate_qr_code_base64(provisioning_uri):
    """
    Generate a QR code image from the provisioning URI and return it as a
    Base64-encoded PNG string. This can be embedded directly into an HTML
    <img> tag using: src="data:image/png;base64,{returned_string}"

    Parameters:
        provisioning_uri (str): The otpauth:// URI to encode into the QR code.

    Returns:
        A Base64-encoded string of the QR code PNG image.
    """
    # Create a QR code image using the qrcode library
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=8,
        border=4,
    )
    qr.add_data(provisioning_uri)
    qr.make(fit=True)

    # Generate the image with a dark background to match PhishGuard's dark theme
    img = qr.make_image(fill_color='#e2e8f0', back_color='#0d1029')

    # Convert the image to a Base64-encoded PNG string
    buffer = io.BytesIO()
    img.save(buffer, format='PNG')
    buffer.seek(0)
    img_base64 = base64.b64encode(buffer.getvalue()).decode('utf-8')

    return img_base64
