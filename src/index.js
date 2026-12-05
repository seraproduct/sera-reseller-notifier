/**
 * Sera Product Reseller Telegram Notification Worker
 * Cloudflare Workers + Firebase REST API + Web Crypto JWT Verification & Signing
 */

const MAX_BODY_BYTES = 2048; // 2KB max request payload
const RATE_LIMIT_WINDOW_SEC = 60;
const RATE_LIMIT_MAX_REQUESTS = 10;

// In-memory cache for Google public JWKS keys & service account OAuth token
let cachedGoogleCerts = { keys: null, expiresAt: 0 };
let cachedAccessToken = { token: null, expiresAt: 0 };

// ============================================================================
// CORS & HTTP RESPONSE HELPERS
// ============================================================================
function getAllowedOrigins(env) {
    const raw = env.ALLOWED_ORIGIN || "https://seraproduct.com,https://www.seraproduct.com";
    return raw
        .split(",")
        .map((origin) => origin.trim())
        .filter(Boolean);
}

function getCorsHeaders(request, env) {
    const allowedOrigins = getAllowedOrigins(env);
    const origin = request.headers.get("Origin");

    if (origin && allowedOrigins.includes(origin)) {
        return {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, Authorization",
            "Access-Control-Max-Age": "86400",
            "Vary": "Origin"
        };
    }
    return { "Vary": "Origin" };
}

function jsonResponse(data, status, corsHeaders) {
    return new Response(JSON.stringify(data), {
        status,
        headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
            ...corsHeaders
        }
    });
}

// ============================================================================
// BASE64URL & WEB CRYPTO HELPERS
// ============================================================================
function base64UrlEncode(input) {
    const bytes = typeof input === "string" ? new TextEncoder().encode(input) : new Uint8Array(input);
    let binary = "";
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecodeToUint8Array(base64Url) {
    const base64 = base64Url.replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

function pemToArrayBuffer(pem) {
    const cleanPem = pem
        .replace(/\\n/g, "\n")
        .replace("-----BEGIN PRIVATE KEY-----", "")
        .replace("-----END PRIVATE KEY-----", "")
        .replace(/\s+/g, "");
    const binary = atob(cleanPem);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
}

// ============================================================================
// FIREBASE ID TOKEN VERIFICATION (RS256 VIA GOOGLE JWKS)
// ============================================================================
async function getGooglePublicKeys() {
    const now = Date.now();
    if (cachedGoogleCerts.keys && now < cachedGoogleCerts.expiresAt) {
        return cachedGoogleCerts.keys;
    }

    const res = await fetch(
        "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
    );
    if (!res.ok) {
        throw new Error("Failed to fetch Google public keys");
    }

    const cacheControl = res.headers.get("Cache-Control") || "";
    const maxAgeMatch = cacheControl.match(/max-age=(\d+)/);
    const maxAgeSec = maxAgeMatch ? parseInt(maxAgeMatch[1], 10) : 3600;

    const data = await res.json();
    cachedGoogleCerts = {
        keys: data.keys || [],
        expiresAt: now + maxAgeSec * 1000
    };
    return cachedGoogleCerts.keys;
}

async function verifyFirebaseIdToken(idToken, projectId) {
    const parts = idToken.split(".");
    if (parts.length !== 3) {
        throw new Error("Malformed JWT");
    }

    const [encodedHeader, encodedPayload, encodedSignature] = parts;
    const header = JSON.parse(new TextDecoder().decode(base64UrlDecodeToUint8Array(encodedHeader)));
    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecodeToUint8Array(encodedPayload)));

    if (header.alg !== "RS256" || !header.kid) {
        throw new Error("Unsupported JWT algorithm or missing kid");
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const expectedIssuer = `https://securetoken.google.com/${projectId}`;

    if (payload.aud !== projectId) throw new Error("Invalid token audience");
    if (payload.iss !== expectedIssuer) throw new Error("Invalid token issuer");
    if (!payload.sub || typeof payload.sub !== "string") throw new Error("Missing token subject");
    if (typeof payload.exp !== "number" || payload.exp <= nowSec) throw new Error("Token expired");
    if (typeof payload.iat !== "number" || payload.iat > nowSec + 60) throw new Error("Token issued in future");

    const jwks = await getGooglePublicKeys();
    const jwk = jwks.find((k) => k.kid === header.kid);
    if (!jwk) {
        throw new Error("Matching public key not found");
    }

    const cryptoKey = await crypto.subtle.importKey(
        "jwk",
        jwk,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"]
    );

    const signedData = new TextEncoder().encode(`${encodedHeader}.${encodedPayload}`);
    const signatureBytes = base64UrlDecodeToUint8Array(encodedSignature);

    const isValid = await crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5",
        cryptoKey,
        signatureBytes,
        signedData
    );

    if (!isValid) {
        throw new Error("Invalid JWT signature");
    }

    return payload;
}

// ============================================================================
// GOOGLE SERVICE ACCOUNT OAUTH2 TOKEN (FOR FIRESTORE SERVER ACCESS)
// ============================================================================
async function getFirestoreAccessToken(env) {
    const now = Date.now();
    if (cachedAccessToken.token && now < cachedAccessToken.expiresAt - 60000) {
        return cachedAccessToken.token;
    }

    if (!env.FIREBASE_CLIENT_EMAIL || !env.FIREBASE_PRIVATE_KEY) {
        throw new Error("Missing Firebase service account secrets");
    }

    const nowSec = Math.floor(now / 1000);
    const header = { alg: "RS256", typ: "JWT" };
    const claimSet = {
        iss: env.FIREBASE_CLIENT_EMAIL,
        scope: "https://www.googleapis.com/auth/datastore",
        aud: "https://oauth2.googleapis.com/token",
        iat: nowSec,
        exp: nowSec + 3600
    };

    const encodedHeader = base64UrlEncode(JSON.stringify(header));
    const encodedClaims = base64UrlEncode(JSON.stringify(claimSet));
    const unsignedJwt = `${encodedHeader}.${encodedClaims}`;

    const privateKey = await crypto.subtle.importKey(
        "pkcs8",
        pemToArrayBuffer(env.FIREBASE_PRIVATE_KEY),
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["sign"]
    );

    const signature = await crypto.subtle.sign(
        "RSASSA-PKCS1-v1_5",
        privateKey,
        new TextEncoder().encode(unsignedJwt)
    );

    const signedJwt = `${unsignedJwt}.${base64UrlEncode(signature)}`;

    const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
            grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
            assertion: signedJwt
        })
    });

    if (!tokenRes.ok) {
        throw new Error(`OAuth token exchange failed: ${tokenRes.status}`);
    }

    const tokenData = await tokenRes.json();
    cachedAccessToken = {
        token: tokenData.access_token,
        expiresAt: now + (tokenData.expires_in || 3600) * 1000
    };

    return cachedAccessToken.token;
}

// ============================================================================
// FIRESTORE REST API HELPERS
// ============================================================================
function parseFirestoreValue(valObj) {
    if (!valObj) return null;
    if ("stringValue" in valObj) return valObj.stringValue;
    if ("integerValue" in valObj) return Number(valObj.integerValue);
    if ("doubleValue" in valObj) return Number(valObj.doubleValue);
    if ("booleanValue" in valObj) return Boolean(valObj.booleanValue);
    if ("timestampValue" in valObj) return valObj.timestampValue;
    if ("nullValue" in valObj) return null;
    return null;
}

function parseFirestoreDocument(docJson) {
    const fields = docJson.fields || {};
    const result = {};
    for (const [key, val] of Object.entries(fields)) {
        result[key] = parseFirestoreValue(val);
    }
    return result;
}

async function getFirestoreDoc(projectId, accessToken, collectionPath, docId) {
    const url = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/${collectionPath}/${docId}`;
    const res = await fetch(url, {
        headers: { Authorization: `Bearer ${accessToken}` }
    });

    if (res.status === 404) return null;
    if (!res.ok) {
        throw new Error(`Firestore read failed (${collectionPath}/${docId}): ${res.status}`);
    }

    const json = await res.json();
    return parseFirestoreDocument(json);
}

/**
 * Atomically creates an idempotency lock document in `telegram_notification_locks/{uid}`.
 * Uses `currentDocument.exists = false` so concurrent requests cannot send duplicate messages.
 */
async function acquireNotificationLock(projectId, accessToken, uid) {
    const url = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents:commit`;
    const docName = `projects/${projectId}/databases/(default)/documents/telegram_notification_locks/${uid}`;

    const res = await fetch(url, {
        method: "POST",
        headers: {
            Authorization: `Bearer ${accessToken}`,
            "Content-Type": "application/json"
        },
        body: JSON.stringify({
            writes: [
                {
                    update: {
                        name: docName,
                        fields: {
                            status: { stringValue: "PROCESSING" },
                            lockedAt: { timestampValue: new Date().toISOString() }
                        }
                    },
                    currentDocument: { exists: false }
                }
            ]
        })
    });

    if (res.status === 400 || res.status === 409) {
        // Lock document already exists -> inspect status
        const existingLock = await getFirestoreDoc(
            projectId,
            accessToken,
            "telegram_notification_locks",
            uid
        );
        if (existingLock && existingLock.status === "SENT") {
            return { acquired: false, alreadySent: true };
        }
        // If previous attempt failed and left status = FAILED, allow safe retry
        if (existingLock && existingLock.status === "FAILED") {
            await updateNotificationLock(projectId, accessToken, uid, "PROCESSING");
            return { acquired: true, alreadySent: false };
        }
        return { acquired: false, alreadySent: false };
    }

    if (!res.ok) {
        throw new Error(`Lock commit failed: ${res.status}`);
    }

    return { acquired: true, alreadySent: false };
}

async function updateNotificationLock(projectId, accessToken, uid, status) {
    const url = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/telegram_notification_locks/${uid}?updateMask.fieldPaths=status&updateMask.fieldPaths=updatedAt`;
    await fetch(url, {
        method: "PATCH",
        headers: {
            Authorization: `Bearer ${accessToken}`,
            "Content-Type": "application/json"
        },
        body: JSON.stringify({
            fields: {
                status: { stringValue: status },
                updatedAt: { timestampValue: new Date().toISOString() }
            }
        })
    });
}

// ============================================================================
// TELEGRAM FORMATTING & DELIVERY
// ============================================================================
function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function formatDhakaTime(isoTimestamp) {
    try {
        const date = isoTimestamp ? new Date(isoTimestamp) : new Date();
        return new Intl.DateTimeFormat("bn-BD", {
            timeZone: "Asia/Dhaka",
            dateStyle: "medium",
            timeStyle: "short"
        }).format(date);
    } catch {
        return new Date().toISOString();
    }
}

function sanitizeImageUrl(url) {
    if (typeof url !== "string" || !url.startsWith("https://")) return "";
    return escapeHtml(url);
}

function buildTelegramMessage(reseller) {
    const name = escapeHtml(reseller.name);
    const email = escapeHtml(reseller.email || "দেওয়া হয়নি");
    const phone = escapeHtml(reseller.phone);
    const whatsApp = escapeHtml(reseller.whatsApp);
    const uid = escapeHtml(reseller.uid);
    const referralCode = reseller.refferalCode
        ? escapeHtml(reseller.refferalCode)
        : "ব্যবহার করা হয়নি";
    const nidFrontUrl = sanitizeImageUrl(reseller.nidFront);
    const nidBackUrl = sanitizeImageUrl(reseller.nidBack);
    const createdAtFormatted = escapeHtml(formatDhakaTime(reseller.createdAt));

    return [
        "<b>নতুন রিসেলার একাউন্ট তৈরি হয়েছে!</b>",
        "",
        `<b>নাম:</b> ${name}`,
        `<b>ইমেইল:</b> ${email}`,
        `<b>মোবাইল:</b> <code>${phone}</code>`,
        `<b>WhatsApp:</b> <code>${whatsApp}</code>`,
        "",
        `<b>UID:</b> <code>${uid}</code>`,
        `<b>রেফারেল কোড:</b> ${referralCode}`,
        "<b>স্ট্যাটাস:</b> Pending Verification",
        "",
        `<b>NID Front:</b> <a href="${nidFrontUrl}">সামনের ছবি দেখুন</a>`,
        `<b>NID Back:</b> <a href="${nidBackUrl}">পেছনের ছবি দেখুন</a>`,
        "",
        "<b>সম্মতি:</b> নীতিমালা ও প্রাইভেসি পলিসি গ্রহণ করা হয়েছে।",
        `<b>সময়:</b> ${createdAtFormatted}`
    ].join("\n");
}

async function sendTelegramHtmlMessage(botToken, chatId, htmlText) {
    const telegramUrl = `https://api.telegram.org/bot${botToken}/sendMessage`;
    const res = await fetch(telegramUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            chat_id: chatId,
            text: htmlText,
            parse_mode: "HTML",
            disable_web_page_preview: true
        })
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.ok) {
        throw new Error(`Telegram API error (${res.status})`);
    }
    return data;
}

// ============================================================================
// RATE LIMITING (EDGE CACHE API)
// ============================================================================
async function isRateLimited(clientIp) {
    const cache = caches.default;
    const keyUrl = new URL(`https://rate-limit.internal/notify/${encodeURIComponent(clientIp)}`);
    const cachedRes = await cache.match(keyUrl);

    let count = 0;
    if (cachedRes) {
        count = parseInt(await cachedRes.text(), 10) || 0;
    }

    if (count >= RATE_LIMIT_MAX_REQUESTS) {
        return true;
    }

    const updatedRes = new Response(String(count + 1), {
        headers: {
            "Cache-Control": `public, max-age=${RATE_LIMIT_WINDOW_SEC}`
        }
    });
    await cache.put(keyUrl, updatedRes);
    return false;
}

// ============================================================================
// MAIN WORKER ENTRYPOINT
// ============================================================================
export default {
    async fetch(request, env, ctx) {
        const corsHeaders = getCorsHeaders(request, env);
        const url = new URL(request.url);

        // Preflight CORS
        if (request.method === "OPTIONS") {
            return new Response(null, { status: 204, headers: corsHeaders });
        }

        // Enforce strict origin match (supports both seraproduct.com and www.seraproduct.com)
        const allowedOrigins = getAllowedOrigins(env);
        const requestOrigin = request.headers.get("Origin");
        if (!requestOrigin || !allowedOrigins.includes(requestOrigin)) {
            return jsonResponse({ success: false, error: "Forbidden origin" }, 403, corsHeaders);
        }

        // Route check
        if (request.method !== "POST" || url.pathname !== "/notify-reseller") {
            return jsonResponse({ success: false, error: "Not found" }, 404, corsHeaders);
        }

        // Rate limit check
        const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
        if (await isRateLimited(clientIp)) {
            return jsonResponse(
                { success: false, error: "Too many requests. Please try again later." },
                429,
                corsHeaders
            );
        }

        // Request body size check
        const contentLength = parseInt(request.headers.get("Content-Length") || "0", 10);
        if (contentLength > MAX_BODY_BYTES) {
            return jsonResponse({ success: false, error: "Payload too large" }, 413, corsHeaders);
        }

        const rawBody = await request.text();
        if (rawBody.length > MAX_BODY_BYTES) {
            return jsonResponse({ success: false, error: "Payload too large" }, 413, corsHeaders);
        }

        let body;
        try {
            body = JSON.parse(rawBody);
        } catch {
            return jsonResponse({ success: false, error: "Invalid JSON payload" }, 400, corsHeaders);
        }

        // Authenticate Bearer token
        const authHeader = request.headers.get("Authorization") || "";
        if (!authHeader.startsWith("Bearer ")) {
            return jsonResponse({ success: false, error: "Unauthorized" }, 401, corsHeaders);
        }
        const idToken = authHeader.slice(7).trim();

        const projectId = env.FIREBASE_PROJECT_ID || "sera-product";
        let decodedToken;
        try {
            decodedToken = await verifyFirebaseIdToken(idToken, projectId);
        } catch {
            return jsonResponse({ success: false, error: "Invalid or expired authentication token" }, 401, corsHeaders);
        }

        // Verify caller UID matches submitted UID
        const submittedUid = typeof body.uid === "string" ? body.uid.trim() : "";
        if (!submittedUid || decodedToken.sub !== submittedUid) {
            return jsonResponse({ success: false, error: "UID mismatch" }, 403, corsHeaders);
        }

        let accessToken;
        try {
            accessToken = await getFirestoreAccessToken(env);
        } catch (err) {
            console.error("Service account auth error:", err.message);
            return jsonResponse({ success: false, error: "Server configuration error" }, 500, corsHeaders);
        }

        try {
            // 1. Fetch & verify reseller document
            const reseller = await getFirestoreDoc(projectId, accessToken, "reseller", submittedUid);
            if (!reseller) {
                return jsonResponse({ success: false, error: "Reseller record not found" }, 404, corsHeaders);
            }

            // 2. Verify required registration state & consent flags
            if (reseller.active !== false || reseller.verified !== false) {
                return jsonResponse(
                    { success: false, error: "Reseller account is not in pending state" },
                    400,
                    corsHeaders
                );
            }

            if (reseller.termsAccepted !== true || reseller.privacyPolicyAccepted !== true) {
                return jsonResponse(
                    { success: false, error: "Required policy consents are missing" },
                    400,
                    corsHeaders
                );
            }

            // 3. Acquire idempotency lock to prevent duplicate Telegram notifications
            const lock = await acquireNotificationLock(projectId, accessToken, submittedUid);
            if (!lock.acquired) {
                if (lock.alreadySent) {
                    return jsonResponse(
                        { success: true, message: "Notification already delivered" },
                        200,
                        corsHeaders
                    );
                }
                return jsonResponse(
                    { success: false, error: "Notification is currently being processed" },
                    409,
                    corsHeaders
                );
            }

            // 4. Read Telegram credentials from Firestore: telegrams/notification
            const telegramConfig = await getFirestoreDoc(
                projectId,
                accessToken,
                "telegrams",
                "notification"
            );

            if (
                !telegramConfig ||
                typeof telegramConfig.TELEGRAM_BOT_TOKEN !== "string" ||
                !telegramConfig.TELEGRAM_BOT_TOKEN ||
                telegramConfig.TELEGRAM_CHAT_ID === null ||
                telegramConfig.TELEGRAM_CHAT_ID === undefined
            ) {
                await updateNotificationLock(projectId, accessToken, submittedUid, "FAILED");
                return jsonResponse(
                    { success: false, error: "Notification service unavailable" },
                    500,
                    corsHeaders
                );
            }

            // 5. Build and send Telegram message
            const messageHtml = buildTelegramMessage(reseller);

            try {
                await sendTelegramHtmlMessage(
                    telegramConfig.TELEGRAM_BOT_TOKEN,
                    telegramConfig.TELEGRAM_CHAT_ID,
                    messageHtml
                );
                await updateNotificationLock(projectId, accessToken, submittedUid, "SENT");
            } catch (tgErr) {
                await updateNotificationLock(projectId, accessToken, submittedUid, "FAILED");
                throw tgErr;
            }

            return jsonResponse(
                { success: true, message: "Notification sent successfully" },
                200,
                corsHeaders
            );
        } catch (err) {
            console.error("Notification processing error:", err.message);
            return jsonResponse(
                { success: false, error: "Failed to deliver notification" },
                502,
                corsHeaders
            );
        }
    }
};
