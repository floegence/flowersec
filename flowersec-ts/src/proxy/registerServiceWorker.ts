export type RegisterServiceWorkerOptions = Readonly<{
  scriptUrl: string;
  scope?: string;
  repairQueryKey?: string;
  maxRepairAttempts?: number;
  controllerTimeoutMs?: number;
}>;

function currentAttempt(key: string, location: Location): number {
  try {
    const value = Number(new URL(location.href).searchParams.get(key) ?? "0");
    return Number.isSafeInteger(value) && value >= 0 ? value : 0;
  } catch {
    return 0;
  }
}
function repairNavigation(key: string, attempt: number, location: Location): never {
  const target = new URL(location.href);
  target.searchParams.set(key, String(attempt));
  location.replace(target.toString());
  throw new Error("service worker controller navigation started");
}

export function matchesServiceWorkerRegistration(
  registration: ServiceWorkerRegistration | undefined,
  controller: ServiceWorker | null,
  expected: Readonly<{ scriptUrl: string; scope: string }>,
  base = globalThis.location.href,
): boolean {
  return controller !== null && registration?.active === controller &&
    controller.scriptURL === new URL(expected.scriptUrl, base).href &&
    registration.scope === new URL(expected.scope, base).href;
}

export async function registerServiceWorkerAndEnsureControl(options: RegisterServiceWorkerOptions): Promise<void> {
  return registerWindowWorker(options, globalThis);
}

export async function registerWindowWorker(options: RegisterServiceWorkerOptions, target: Pick<Window, "navigator" | "location">, signal?: AbortSignal): Promise<void> {
  signal?.throwIfAborted();
  const serviceWorker = target.navigator?.serviceWorker;
  if (serviceWorker === undefined) throw new Error("service workers are unavailable");
  const scriptUrl = options.scriptUrl.trim();
  const scope = options.scope?.trim() || "/";
  if (scriptUrl === "" || scope === "") throw new TypeError("service worker script and scope are required");
  const timeoutMs = options.controllerTimeoutMs ?? 8_000;
  const maxAttempts = options.maxRepairAttempts ?? 2;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > 60_000 || !Number.isSafeInteger(maxAttempts) || maxAttempts < 0 || maxAttempts > 5) {
    throw new TypeError("invalid service worker control policy");
  }
  const controlled = await new Promise<boolean>((resolve, reject) => {
    let registration: ServiceWorkerRegistration | undefined;
    const cleanup = () => {
      clearTimeout(timer);
      serviceWorker.removeEventListener("controllerchange", onChange);
      signal?.removeEventListener("abort", onAbort);
    };
    const onAbort = () => { cleanup(); reject(signal?.reason); };
    const onChange = () => {
      if (matchesServiceWorkerRegistration(registration, serviceWorker.controller, { scriptUrl, scope }, target.location.href)) {
        cleanup(); resolve(true);
      }
    };
    const timer = setTimeout(() => { cleanup(); resolve(false); }, timeoutMs);
    signal?.addEventListener("abort", onAbort, { once: true });
    serviceWorker.addEventListener("controllerchange", onChange);
    try {
      void serviceWorker.register(scriptUrl, { scope }).then(result => {
        registration = result;
        onChange();
      }).catch(error => { cleanup(); reject(error); });
    } catch (error) { cleanup(); reject(error); }
  });
  signal?.throwIfAborted();
  if (controlled) return;

  const key = options.repairQueryKey?.trim() || "_flowersec_sw_repair";
  const attempt = currentAttempt(key, target.location);
  if (attempt >= maxAttempts) throw new Error("service worker did not take control");
  repairNavigation(key, attempt + 1, target.location);
}
