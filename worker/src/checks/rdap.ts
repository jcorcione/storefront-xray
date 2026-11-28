// ============================================================
// checks/rdap.ts – RDAP domain age & registration info
// ============================================================

import type { RdapResult } from "../types.js";

interface RdapEvent {
  eventAction: string;
  eventDate: string;
}

interface RdapEntity {
  roles: string[];
  vcardArray?: unknown[];
  // Registrar name may also appear as publicIds or handle
  handle?: string;
  // May have ldhName for some registrars
  ldhName?: string;
}

interface RdapDomain {
  events?: RdapEvent[];
  entities?: RdapEntity[];
}

function extractRegistrarName(entities?: RdapEntity[]): string | null {
  if (!entities) return null;
  for (const e of entities) {
    if (!Array.isArray(e.roles) || !e.roles.includes("registrar")) continue;
    // Try to get name from vcardArray
    if (Array.isArray(e.vcardArray) && e.vcardArray.length >= 2) {
      const props = e.vcardArray[1] as Array<[string, unknown, string, string]>;
      if (Array.isArray(props)) {
        for (const prop of props) {
          if (Array.isArray(prop) && prop[0] === "fn" && typeof prop[3] === "string") {
            return prop[3];
          }
        }
      }
    }
    if (e.handle) return e.handle;
    if (e.ldhName) return e.ldhName;
  }
  return null;
}

export async function checkRdap(apex: string): Promise<RdapResult> {
  const FAIL: RdapResult = {
    available: false,
    domainAgeDays: null,
    registrationTermDays: null,
    registrar: null,
    registrationDate: null,
    expirationDate: null,
  };

  try {
    const resp = await fetch(`https://rdap.org/domain/${apex}`, {
      redirect: "follow",
      signal: AbortSignal.timeout(4000),
      headers: { Accept: "application/rdap+json, application/json" },
    });

    if (resp.status === 404 || resp.status === 400) return FAIL; // domain not registered or unsupported TLD

    if (!resp.ok) return FAIL;

    const data = (await resp.json()) as RdapDomain;

    let registrationDate: string | null = null;
    let expirationDate: string | null = null;

    if (Array.isArray(data.events)) {
      for (const ev of data.events) {
        const action = (ev.eventAction || "").toLowerCase();
        if (action === "registration") registrationDate = ev.eventDate;
        if (action === "expiration") expirationDate = ev.eventDate;
      }
    }

    const now = Date.now();
    let domainAgeDays: number | null = null;
    if (registrationDate) {
      const ms = now - new Date(registrationDate).getTime();
      domainAgeDays = Math.max(0, Math.floor(ms / 86_400_000));
    }

    let registrationTermDays: number | null = null;
    if (registrationDate && expirationDate) {
      const ms =
        new Date(expirationDate).getTime() -
        new Date(registrationDate).getTime();
      registrationTermDays = Math.max(0, Math.floor(ms / 86_400_000));
    }

    const registrar = extractRegistrarName(data.entities);

    return {
      available: true,
      domainAgeDays,
      registrationTermDays,
      registrar,
      registrationDate,
      expirationDate,
    };
  } catch {
    return FAIL;
  }
}
