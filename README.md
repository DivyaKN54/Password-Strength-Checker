# Password Strength Checker

A small, privacy-conscious Python command-line program for reviewing password length, character requirements, estimated entropy, and matches against a curated local list of common weak passwords.

> **Privacy:** Passwords are entered with hidden terminal input, checked on your computer, and are not saved to a file or transmitted. Do not use any sample password in a real account.

## Features

- Checks a minimum length of **12 characters**, uppercase letters, lowercase letters, digits, and special characters.
- Estimates entropy in bits using the password length and the character groups present.
- Checks for an exact, case-insensitive match in `common_passwords.txt`.
- Classifies a password as **Weak**, **Moderate**, **Strong**, or **Exceptional**.
- Lists missing requirements and gives practical recommendations.
- Uses only the Python standard library; no internet access or third-party packages are needed.

### How the estimate and categories work

Estimated entropy is calculated as `length × log2(estimated character-set size)`. This is a conventional estimate, not a guarantee: a predictable phrase or keyboard pattern can be much easier to guess than the number suggests. A local-list match or fewer than eight characters is always **Weak**. Other category thresholds are under 40 bits (**Weak**), 40 to under 60 (**Moderate**), 60 to under 80 (**Strong**), and 80 or more (**Exceptional**). Missing any policy requirement caps the category at **Moderate**. The report still shows the entropy estimate separately.

`common_passwords.txt` is a short, curated educational list of common weak examples, not a complete breach database or a downloaded credential dump. A no-match result does not prove that a password is safe.

## Requirements

- Python **3.10 or newer**
- No third-party dependencies

## Step-by-step: run the checker

1. Download and extract `password-strength-checker.zip` (or save the project files together in one folder).
2. Open a terminal in that folder:
   - **Windows:** Open the folder in File Explorer, select the address bar, type `cmd`, then press Enter. Alternatively, open PowerShell and use `cd path\to\password-strength-checker`.
   - **macOS/Linux:** Open Terminal and use `cd /path/to/password-strength-checker`.
3. Check Python is installed: `python --version` (on some systems use `python3 --version`). Confirm it reports 3.10 or newer.
4. Start the checker:
   - Windows: `python password_checker.py`
   - macOS/Linux: `python3 password_checker.py`
5. Type a password when prompted. The characters will not appear on screen; press Enter when done.
6. Read the checklist, entropy estimate, local-list result, strength classification, and recommendations.

Run the test suite from the same folder with `python -m unittest -v` (macOS/Linux may use `python3 -m unittest -v`). The tests cover weak, moderate, strong, and exceptional examples without printing them.

## Sample test cases

These are public examples for testing only. **Never reuse them as personal passwords.**

| Sample input | Expected result | Why |
| --- | --- | --- |
| `password` | Weak | Matches the local weak-password list and is short. |
| `Ab3!xY7q` | Moderate | Uses all four character groups, but is shorter than the 12-character policy. |
| `r8!Qv4#Lm2@x` | Strong | Meets the policy and estimates to about 78.7 bits. |
| `G7!rQ2#vM9@xL` | Exceptional | Meets the policy and estimates to about 85.2 bits. |

## Sample command-line output

The example below shows the Moderate test case. Exact entropy rounding may vary slightly by Python/platform math implementation.

```text
Enter a password to check (input is hidden):
PASSWORD SECURITY ASSESSMENT
=============================
Password length: 8 characters

Policy requirements:
  [MISSING] At least 12 characters
  [PASS] At least one uppercase letter (A-Z)
  [PASS] At least one lowercase letter (a-z)
  [PASS] At least one digit (0-9)
  [PASS] At least one special character

Estimated entropy: 52.4 bits
  (length and observed character-set estimate; not a guarantee of randomness)
Local common-password check: No match found
Overall strength: MODERATE

Recommendations:
  - Add at least 12 characters.
  - Increase length and meet every policy requirement to improve the assessment.

Privacy: the password is evaluated locally and is not saved or transmitted.
```

The sample prompt above does not show typed characters; actual terminal behavior hides them.

## Upload the project to GitHub

1. Create a GitHub account or sign in at [github.com](https://github.com).
2. Select **New repository**, give it a name such as `password-strength-checker`, and create it. For a first upload, leave “Add a README” unchecked because this project already contains one.
3. Install Git if it is not already installed, then open a terminal in the project folder.
4. Run these commands, replacing `YOUR-USERNAME` with your GitHub username:

   ```bash
   git init
   git add password_checker.py common_passwords.txt README.md requirements.txt test_password_checker.py
   git commit -m "Add password strength checker"
   git branch -M main
   git remote add origin https://github.com/YOUR-USERNAME/password-strength-checker.git
   git push -u origin main
   ```

5. If GitHub asks you to authenticate, follow its browser sign-in prompt or use a personal access token through Git Credential Manager. Do not put a password or token into the project files.
6. Refresh the repository page and confirm the project files appear. Keep the repository public only if your course submission requires it.

## Capture command-line screenshots for submission

1. Open a terminal in the project folder and run the checker.
2. Enter one of the sample passwords; the input stays hidden. Capture the results shown after you press Enter.
3. For each required strength category, run the program again with its corresponding sample from the table. The output shows the strength and recommendations, not the entered password.
4. Resize the terminal so the complete report is visible without horizontal scrolling. Use a readable font size and close unrelated windows or tabs.
5. Capture the terminal:
   - **Windows:** Press `Win + Shift + S`, select the terminal area, then save the snip.
   - **macOS:** Press `Shift + Command + 4`, then drag over the terminal output.
   - **Linux:** Use the desktop screenshot shortcut (often `Print Screen`) or the installed screenshot tool.
6. Save each image with a clear name such as `password-checker-moderate.png`. Include screenshots only if your instructor requests them; this project does not require screenshot files to run.

## Project files

- `password_checker.py` — main command-line application.
- `common_passwords.txt` — small local list used for dictionary matching.
- `test_password_checker.py` — standard-library unit tests with four strength examples.
- `requirements.txt` — notes that there are no external packages to install.
- `README.md` — setup, usage, sample output, GitHub, and screenshot instructions.
