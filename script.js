const STORAGE_KEY = "fieldnote-demo-accounts";
const SESSION_KEY = "fieldnote-demo-session";
const PBKDF2_ITERATIONS = 120000;

const signinForm = document.querySelector("#signin-form");
const signupForm = document.querySelector("#signup-form");
const signinTab = document.querySelector("#signin-tab");
const signupTab = document.querySelector("#signup-tab");
const formTitle = document.querySelector("#form-title");
const formSubtitle = document.querySelector("#form-subtitle");
const formEyebrow = document.querySelector("#form-eyebrow");
const message = document.querySelector("#form-message");
const authCard = document.querySelector("#auth-card");
const dashboard = document.querySelector("#dashboard");

function readAccounts() {
  const saved = localStorage.getItem(STORAGE_KEY);
  if (!saved) return {};

  const accounts = JSON.parse(saved);
  if (!accounts || typeof accounts !== "object" || Array.isArray(accounts)) {
    throw new Error("Saved demo account data is invalid.");
  }
  return accounts;
}

function showMessage(text, kind) {
  message.textContent = text;
  message.dataset.kind = kind;
  message.hidden = false;
}

function clearMessage() {
  message.textContent = "";
  message.hidden = true;
  delete message.dataset.kind;
}

function showMode(mode) {
  const signingUp = mode === "signup";
  signinForm.hidden = signingUp;
  signupForm.hidden = !signingUp;
  signinTab.classList.toggle("is-active", !signingUp);
  signupTab.classList.toggle("is-active", signingUp);
  signinTab.setAttribute("aria-selected", String(!signingUp));
  signupTab.setAttribute("aria-selected", String(signingUp));
  formEyebrow.textContent = signingUp ? "A FRESH PAGE" : "YOUR NEXT CHAPTER";
  formTitle.textContent = signingUp ? "Create your account" : "Welcome back";
  formSubtitle.textContent = signingUp ? "A few details, then you're all set." : "Pick up right where you left off.";
  clearMessage();
}

function bytesToHex(bytes) {
  return Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, "0")).join("");
}

async function hashPassword(password, saltHex) {
  const salt = saltHex
    ? Uint8Array.from(saltHex.match(/.{1,2}/g), byte => parseInt(byte, 16))
    : crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const derivedBits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    keyMaterial,
    256
  );
  return { salt: bytesToHex(salt), hash: bytesToHex(derivedBits) };
}

function clearInvalidStates(form) {
  form.querySelectorAll("[aria-invalid='true']").forEach(input => input.removeAttribute("aria-invalid"));
}

function markInvalid(input) {
  input.setAttribute("aria-invalid", "true");
  input.focus();
}

function displayDashboard(account) {
  authCard.hidden = true;
  dashboard.hidden = false;
  document.querySelector("#profile-name").textContent = account.name;
  document.querySelector("#profile-email").textContent = account.email;
  document.querySelector("#profile-place").textContent = account.place || "Making a home wherever you are";
  const initials = account.name.trim().split(/\s+/).slice(0, 2).map(part => part[0]).join("").toUpperCase();
  document.querySelector("#profile-initials").textContent = initials || "FN";
}

function displayAuth() {
  dashboard.hidden = true;
  authCard.hidden = false;
  showMode("signin");
}

signinTab.addEventListener("click", () => showMode("signin"));
signupTab.addEventListener("click", () => showMode("signup"));

document.querySelectorAll("[data-switch]").forEach(button => {
  button.addEventListener("click", () => showMode(button.dataset.switch));
});

signinForm.addEventListener("submit", async event => {
  event.preventDefault();
  clearMessage();
  clearInvalidStates(signinForm);

  const emailInput = document.querySelector("#signin-email");
  const passwordInput = document.querySelector("#signin-password");
  const email = emailInput.value.trim().toLowerCase();
  const password = passwordInput.value;

  if (!emailInput.validity.valid) {
    markInvalid(emailInput);
    showMessage("Enter a valid email address.", "error");
    return;
  }
  if (!password) {
    markInvalid(passwordInput);
    showMessage("Enter your password to continue.", "error");
    return;
  }

  try {
    const account = readAccounts()[email];
    if (!account) {
      showMessage("We couldn't find an account with that email. Create an account to get started.", "error");
      return;
    }

    const verification = await hashPassword(password, account.salt);
    if (verification.hash !== account.passwordHash) {
      showMessage("That password doesn't match this account. Please try again.", "error");
      return;
    }

    sessionStorage.setItem(SESSION_KEY, email);
    displayDashboard(account);
  } catch (error) {
    showMessage("Unable to sign in because browser storage is unavailable or invalid.", "error");
    console.error("Sign-in failed:", error);
  }
});

signupForm.addEventListener("submit", async event => {
  event.preventDefault();
  clearMessage();
  clearInvalidStates(signupForm);

  const nameInput = document.querySelector("#signup-name");
  const emailInput = document.querySelector("#signup-email");
  const passwordInput = document.querySelector("#signup-password");
  const confirmInput = document.querySelector("#signup-confirm");
  const termsInput = document.querySelector("#terms");
  const name = nameInput.value.trim();
  const email = emailInput.value.trim().toLowerCase();
  const password = passwordInput.value;

  const requiredInputs = [nameInput, emailInput, passwordInput, confirmInput, termsInput];
  const invalidInput = name.length < 2 ? nameInput : requiredInputs.find(input => !input.checkValidity());
  if (invalidInput) {
    markInvalid(invalidInput);
    showMessage(invalidInput === termsInput
      ? "Please agree to the demo terms before creating an account."
      : `Please check the ${invalidInput === nameInput ? "name" : invalidInput === emailInput ? "email address" : invalidInput === passwordInput ? "password (at least 8 characters)" : "password confirmation"} field.`, "error");
    return;
  }
  if (password !== confirmInput.value) {
    markInvalid(confirmInput);
    showMessage("Those passwords don't match. Please check and try again.", "error");
    return;
  }

  try {
    const accounts = readAccounts();
    if (accounts[email]) {
      markInvalid(emailInput);
      showMessage("An account with that email already exists. Try signing in instead.", "error");
      return;
    }

    const credentials = await hashPassword(password);
    const account = {
      name,
      email,
      place: document.querySelector("#signup-place").value.trim(),
      salt: credentials.salt,
      passwordHash: credentials.hash
    };
    accounts[email] = account;
    localStorage.setItem(STORAGE_KEY, JSON.stringify(accounts));
    sessionStorage.setItem(SESSION_KEY, email);
    displayDashboard(account);
  } catch (error) {
    showMessage("Unable to create an account because browser storage or secure cryptography is unavailable.", "error");
    console.error("Sign-up failed:", error);
  }
});

document.querySelector("#signout-button").addEventListener("click", () => {
  sessionStorage.removeItem(SESSION_KEY);
  signinForm.reset();
  displayAuth();
  showMessage("You have been signed out.", "success");
});

try {
  const email = sessionStorage.getItem(SESSION_KEY);
  const account = email ? readAccounts()[email] : null;
  if (account) displayDashboard(account);
  else if (email) sessionStorage.removeItem(SESSION_KEY);
} catch (error) {
  showMessage("Unable to restore your demo session because browser storage is unavailable or invalid.", "error");
  console.error("Session restore failed:", error);
}
