/**
 * DocQevrilo – One-Click Email Verification & OTP Fallback Test Suite
 */

const assert = require("assert");
const http = require("http");
const mailer = require("./mailer");

let capturedVerifyUrl = "";
let capturedOtp = "";

// Intercept sendVerificationEmail in-memory so we never hit external Brevo in local test
mailer.sendVerificationEmail = async (email, otpCode, verifyUrl) => {
  capturedOtp = otpCode;
  capturedVerifyUrl = verifyUrl;
  return { messageId: "mock-local", otpCode };
};

async function run() {
  console.log("=====================================================");
  console.log(" DocQevrilo One-Click & OTP Registration Test Suite");
  console.log("=====================================================\n");

  process.env.PORT = "5098";
  const app = require("./server");
  await new Promise((r) => setTimeout(r, 1200));

  const server = await new Promise((resolve) => {
    const s = http.createServer(app);
    s.listen(0, "127.0.0.1", () => resolve(s));
  });
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // 1. Unverified registration must be blocked
    const unverifiedRes = await fetch(`${baseUrl}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fullName: "Attacker Test",
        email: `unverified_${Date.now()}@example.com`,
        password: "StrongPassword#2026",
        verificationProof: "forged-token",
      }),
    });
    assert.strictEqual(unverifiedRes.status, 400);
    console.log("  ✅ [PASS] Forged/unverified registration rejected (400)");

    // 2. One-click email verification flow
    const email1 = `oneclick_${Date.now()}@example.com`;
    const send1 = await fetch(`${baseUrl}/api/auth/send-email-otp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: "http://localhost:5173" },
      body: JSON.stringify({ email: email1, fullName: "One Click User" }),
    });
    assert.strictEqual(send1.status, 200);
    const send1Data = await send1.json();
    const otp1 = capturedOtp || send1Data.devOtp;
    assert(/^\d{6}$/.test(otp1), "6-digit OTP must be generated");
    assert(capturedVerifyUrl.includes("/api/auth/verify-email-link?token="), "Verify URL must point to backend one-click handler");
    assert(!capturedVerifyUrl.includes(otp1), "Verify URL must NOT expose raw OTP");

    const linkToken = new URL(capturedVerifyUrl).searchParams.get("token");
    const linkRes = await fetch(`${baseUrl}/api/auth/verify-email-link?token=${encodeURIComponent(linkToken)}`, {
      redirect: "manual",
    });
    assert.strictEqual(linkRes.status, 302);
    const loc = linkRes.headers.get("location");
    assert(loc && loc.includes("/register?verifiedToken="), `Expected redirect with verifiedToken, got ${loc}`);
    const verifiedToken = new URL(loc).searchParams.get("verifiedToken");

    // Link token must be single-use
    const replayLinkRes = await fetch(`${baseUrl}/api/auth/verify-email-link?token=${encodeURIComponent(linkToken)}`, {
      redirect: "manual",
    });
    assert.strictEqual(replayLinkRes.status, 302);
    assert(replayLinkRes.headers.get("location").includes("verifyError=expired"));

    // Check verify-session-status preserves name & email
    const statusRes = await fetch(`${baseUrl}/api/auth/verify-session-status?token=${encodeURIComponent(verifiedToken)}`);
    assert.strictEqual(statusRes.status, 200);
    const statusData = await statusRes.json();
    assert.strictEqual(statusData.valid, true);
    assert.strictEqual(statusData.email, email1);
    assert.strictEqual(statusData.fullName, "One Click User");

    // Complete Step 3 Registration using verifiedToken
    const reg1 = await fetch(`${baseUrl}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fullName: statusData.fullName,
        email: statusData.email,
        password: "StrongPassword#2026",
        occupation: "Software Engineer",
        securityPin: "5824",
        verificationProof: verifiedToken,
      }),
    });
    assert.strictEqual(reg1.status, 201);

    // Replay of verifiedToken must fail (jti consumed & email mismatch rejected)
    const statusAfterReg = await fetch(`${baseUrl}/api/auth/verify-session-status?token=${encodeURIComponent(verifiedToken)}`);
    assert.strictEqual(statusAfterReg.status, 401);

    const replayReg = await fetch(`${baseUrl}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fullName: "Replay",
        email: `other_${email1}`,
        password: "StrongPassword#2026",
        verificationProof: verifiedToken,
      }),
    });
    assert.strictEqual(replayReg.status, 400);
    console.log("  ✅ [PASS] One-click email verification, single-use token, Step 3 registration & replay protection");

    // 3. OTP Fallback flow
    const email2 = `otpfallback_${Date.now()}@example.com`;
    capturedOtp = "";
    const send2 = await fetch(`${baseUrl}/api/auth/send-email-otp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: email2, fullName: "OTP Fallback User" }),
    });
    assert.strictEqual(send2.status, 200);
    const otp2 = capturedOtp;
    const verifyOtpRes = await fetch(`${baseUrl}/api/auth/verify-email-otp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: email2, otp: otp2 }),
    });
    assert.strictEqual(verifyOtpRes.status, 200);
    const verifyOtpData = await verifyOtpRes.json();
    assert(verifyOtpData.verificationProof);
    assert.strictEqual(verifyOtpData.fullName, "OTP Fallback User");

    const reg2 = await fetch(`${baseUrl}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fullName: verifyOtpData.fullName,
        email: email2,
        password: "StrongPassword#2026",
        occupation: "Student",
        securityPin: "1234",
        verificationProof: verifyOtpData.verificationProof,
      }),
    });
    assert.strictEqual(reg2.status, 201);
    console.log("  ✅ [PASS] 6-digit OTP fallback verification -> Step 3 registration");
  } finally {
    server.close();
  }

  console.log("\n=====================================================");
  console.log(" ALL ONE-CLICK & OTP REGISTRATION TESTS PASSED!");
  console.log("=====================================================");
  process.exit(0);
}

run().catch((err) => {
  console.error("FAIL:", err);
  process.exit(1);
});
