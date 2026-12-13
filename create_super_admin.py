"""
create_super_admin.py — PhishGuard Super Administrator Seed Script
===================================================================
Run this script ONCE from the project root to insert the first admin account
into the SQLite database.

Usage:
    python create_super_admin.py

The script will prompt you for:
  - Admin email   (press Enter to use the default: admin@phishguard.com)
  - Admin password (must meet the strength policy)

The username is automatically set to "Super Admin" (Title-Cased).
The role is hardcoded to "admin" — this account cannot be created any other way.
"""

import sys
import getpass

# ---------------------------------------------------------------------------
# Step 1: Import the Flask application factory and supporting modules.
# We need an active Flask app context to use SQLAlchemy and Bcrypt.
# ---------------------------------------------------------------------------
from app import create_app
from flask_bcrypt import Bcrypt
from models.models import db, User
from datetime import datetime


# ---------------------------------------------------------------------------
# Helper function: Enforce the same password strength rules used in auth.py
# Keeps the validation logic consistent across the codebase.
# ---------------------------------------------------------------------------
def check_password_strength(password_string):
    """
    Validate that a password meets PhishGuard's minimum strength requirements:
      - At least 8 characters long
      - Contains at least one uppercase letter
      - Contains at least one numeric digit

    Returns:
        (True,  '')            if the password passes all checks
        (False, error_message) if the password fails any check
    """

    # Rule 1: Minimum length of 8 characters
    if len(password_string) < 8:
        return False, 'Password must be at least 8 characters long.'

    # Rule 2: At least one uppercase letter must be present
    has_uppercase = False
    for character in password_string:
        if character.isupper():
            has_uppercase = True
            break

    if not has_uppercase:
        return False, 'Password must contain at least one uppercase letter.'

    # Rule 3: At least one numeric digit must be present
    has_digit = False
    for character in password_string:
        if character.isdigit():
            has_digit = True
            break

    if not has_digit:
        return False, 'Password must contain at least one numeric digit.'

    # All rules passed — password is acceptable
    return True, ''


# ---------------------------------------------------------------------------
# Main execution block — only runs when script is called directly
# ---------------------------------------------------------------------------
def main():
    """
    Interactive seed script to insert the first PhishGuard administrator.
    Guides the operator through email and password entry, then commits
    the new admin account to the SQLite database.
    """

    # Print a clear header so the operator knows what this script does
    print('')
    print('=' * 60)
    print('  PhishGuard — Super Administrator Setup Script')
    print('=' * 60)
    print('  This script inserts the first admin account into the')
    print('  SQLite database. Run it only once during initial setup.')
    print('=' * 60)
    print('')

    # -----------------------------------------------------------------------
    # Step 2: Prompt for admin email with a sensible default.
    # The operator can press Enter to accept the default address.
    # -----------------------------------------------------------------------
    print('  USERNAME  : Super Admin  (fixed — auto Title-Cased)')
    print('  ROLE      : admin        (hardcoded — cannot be changed here)')
    print('')

    # Read the email address from standard input
    # The default value is shown in brackets so the operator knows what to expect
    raw_email_input = input('  Enter admin email [admin@phishguard.com]: ').strip()

    # If the operator pressed Enter without typing, fall back to the default
    if not raw_email_input:
        admin_email = 'admin@phishguard.com'
    else:
        admin_email = raw_email_input.lower()

    print('  Email set to: {}'.format(admin_email))
    print('')

    # -----------------------------------------------------------------------
    # Step 3: Prompt for a password securely.
    # getpass.getpass() hides the input characters (no echo to terminal).
    # We ask twice to confirm the operator did not make a typo.
    # -----------------------------------------------------------------------
    print('  Enter a password for this admin account.')
    print('  Requirements: 8+ characters, one uppercase letter, one digit.')
    print('')

    # First password entry — hidden input
    admin_password = getpass.getpass('  Password: ')

    # Validate the password strength before asking for confirmation
    password_ok, password_error_message = check_password_strength(admin_password)
    if not password_ok:
        print('')
        print('  [ERROR] Password rejected: {}'.format(password_error_message))
        print('  Please run the script again with a stronger password.')
        print('')
        sys.exit(1)

    # Second password entry — confirmation to catch typos
    confirm_password = getpass.getpass('  Confirm password: ')

    if admin_password != confirm_password:
        print('')
        print('  [ERROR] Passwords do not match. Please run the script again.')
        print('')
        sys.exit(1)

    print('')
    print('  Password accepted.')
    print('')

    # -----------------------------------------------------------------------
    # Step 4: Create the Flask application context.
    # SQLAlchemy requires an active app context to perform database operations.
    # -----------------------------------------------------------------------
    flask_app = create_app()
    bcrypt_engine = Bcrypt(flask_app)

    with flask_app.app_context():

        # -------------------------------------------------------------------
        # Step 5: Check whether this email is already registered.
        # If a user with this email exists, we abort to avoid duplicates.
        # -------------------------------------------------------------------
        existing_user_by_email = User.query.filter_by(email=admin_email).first()
        if existing_user_by_email is not None:
            print('  [ERROR] A user with the email "{}" already exists in the database.'.format(admin_email))
            print('  Role of existing account: {}'.format(existing_user_by_email.role))
            print('  Aborting — no changes were made.')
            print('')
            sys.exit(1)

        # -------------------------------------------------------------------
        # Step 6: Check whether the username "Super Admin" is already taken.
        # The username column has a UNIQUE constraint in the database schema.
        # -------------------------------------------------------------------
        existing_user_by_name = User.query.filter_by(username='Super Admin').first()
        if existing_user_by_name is not None:
            print('  [ERROR] A user with the username "Super Admin" already exists.')
            print('  Email of existing account: {}'.format(existing_user_by_name.email))
            print('  Aborting — no changes were made.')
            print('')
            sys.exit(1)

        # -------------------------------------------------------------------
        # Step 7: Hash the password using Flask-Bcrypt.
        # bcrypt automatically generates and embeds a unique salt per call.
        # The resulting hash string is safe to store in the database.
        # -------------------------------------------------------------------
        raw_password_bytes = admin_password.encode('utf-8')
        hashed_password = bcrypt_engine.generate_password_hash(raw_password_bytes).decode('utf-8')

        # -------------------------------------------------------------------
        # Step 8: Build the new User record with admin privileges.
        # Username is hardcoded to "Super Admin" (already Title-Cased).
        # Role is hardcoded to "admin" — this is the only way to get the
        # first admin; subsequent admins are created via the admin panel.
        # -------------------------------------------------------------------
        new_admin_user = User()
        new_admin_user.username      = 'Super Admin'    # Title-Cased fixed username
        new_admin_user.email         = admin_email       # Operator-specified email
        new_admin_user.password_hash = hashed_password  # bcrypt-hashed password
        new_admin_user.role          = 'admin'           # Hardcoded super-admin role
        new_admin_user.is_active     = True              # Account is immediately active
        new_admin_user.is_mfa_verified = False           # First login will require MFA
        new_admin_user.created_at    = datetime.utcnow() # Record creation timestamp

        # -------------------------------------------------------------------
        # Step 9: Commit the new admin user to the database.
        # If the commit fails (e.g., DB locked, constraint violation),
        # we roll back the transaction and print a clear error message.
        # -------------------------------------------------------------------
        try:
            db.session.add(new_admin_user)
            db.session.commit()
        except Exception as database_error:
            db.session.rollback()
            print('  [ERROR] Database commit failed: {}'.format(database_error))
            print('  Aborting — no changes were made.')
            print('')
            sys.exit(1)

        # -------------------------------------------------------------------
        # Step 10: Print a success summary to confirm the operation completed.
        # -------------------------------------------------------------------
        print('=' * 60)
        print('  [SUCCESS] Super Admin account created successfully!')
        print('=' * 60)
        print('  Username : Super Admin')
        print('  Email    : {}'.format(admin_email))
        print('  Role     : admin')
        print('  Active   : Yes')
        print('  MFA      : Will be required on first login')
        print('=' * 60)
        print('')
        print('  You can now log in at /auth/login using these credentials.')
        print('  Keep this password stored safely — there is no password reset')
        print('  built into this development version.')
        print('')


# ---------------------------------------------------------------------------
# Python entry point guard — prevents accidental execution on import
# ---------------------------------------------------------------------------
if __name__ == '__main__':
    main()
