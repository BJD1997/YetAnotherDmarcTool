import { api, ApiError } from "./client";

export interface PasskeyInfo { id: string; name: string; created_at: string; last_used_at: string | null }
export interface PasskeyList { available: boolean; passkeys: PasskeyInfo[] }
// The two kinds of account that sign in here.
export type PasskeyRealm = "/auth" | "/admin";

export const browserHasPasskeys = () => typeof window !== "undefined" && "PublicKeyCredential" in window;

function toBytes(value: string): Uint8Array<ArrayBuffer> {
  const text = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(text, (c) => c.charCodeAt(0));
}

function toText(value: ArrayBuffer | null): string | null {
  if (!value) return null;
  let text = "";
  for (const byte of new Uint8Array(value)) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

interface JsonDescriptor { id: string; type: "public-key" }
type JsonCreation = Omit<PublicKeyCredentialCreationOptions, "challenge" | "user" | "excludeCredentials"> & {
  challenge: string; user: { id: string; name: string; displayName: string }; excludeCredentials?: JsonDescriptor[];
};
type JsonRequest = Omit<PublicKeyCredentialRequestOptions, "challenge" | "allowCredentials"> & {
  challenge: string; allowCredentials?: JsonDescriptor[];
};

// The browser's own error says nothing useful to the person ("The operation
// either timed out or was not allowed").
async function ask(run: () => Promise<Credential | null>): Promise<PublicKeyCredential> {
  try {
    const credential = await run();
    if (credential) return credential as PublicKeyCredential;
  } catch (err) {
    if (err instanceof DOMException && err.name === "InvalidStateError") {
      throw new ApiError(409, "This device already has a passkey for your account.");
    }
  }
  throw new ApiError(400, "No passkey was used. Try again, or choose another way.");
}

export async function addPasskey(realm: PasskeyRealm, currentPassword: string, name: string): Promise<void> {
  const options = await api.post<JsonCreation>(`${realm}/passkeys/register-options`, { current_password: currentPassword });
  const credential = await ask(() => navigator.credentials.create({
    publicKey: {
      ...options,
      challenge: toBytes(options.challenge),
      user: { ...options.user, id: toBytes(options.user.id) },
      excludeCredentials: (options.excludeCredentials ?? []).map((c) => ({ type: c.type, id: toBytes(c.id) })),
    },
  }));
  const response = credential.response as AuthenticatorAttestationResponse;
  await api.post(`${realm}/passkeys/register`, {
    name,
    credential: {
      id: credential.id, rawId: toText(credential.rawId), type: credential.type, clientExtensionResults: {},
      response: { clientDataJSON: toText(response.clientDataJSON), attestationObject: toText(response.attestationObject) },
    },
  });
}

export const signInWithPasskey = (realm: PasskeyRealm) => askPasskeyFor(`${realm}/passkey/options`, `${realm}/passkey/verify`);

// For a platform admin who is already signed in.
export const confirmWithPasskey = () => askPasskeyFor("/admin/confirm/passkey/options", "/admin/confirm/passkey");

async function askPasskeyFor(optionsPath: string, answerPath: string): Promise<void> {
  const options = await api.post<JsonRequest>(optionsPath);
  const credential = await ask(() => navigator.credentials.get({
    publicKey: {
      ...options,
      challenge: toBytes(options.challenge),
      allowCredentials: (options.allowCredentials ?? []).map((c) => ({ type: c.type, id: toBytes(c.id) })),
    },
  }));
  const response = credential.response as AuthenticatorAssertionResponse;
  await api.post(answerPath, {
    credential: {
      id: credential.id, rawId: toText(credential.rawId), type: credential.type, clientExtensionResults: {},
      response: {
        clientDataJSON: toText(response.clientDataJSON), authenticatorData: toText(response.authenticatorData),
        signature: toText(response.signature), userHandle: toText(response.userHandle),
      },
    },
  });
}
