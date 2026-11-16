import { getOtpStatus } from "@/lib/boot";
import { UnlockForm } from "./unlock-form";

export const dynamic = "force-dynamic";

export default async function OtpPage() {
  const res = await getOtpStatus();
  return (
    <>
      <h1>OTP</h1>
      {res.ok && res.mock && <p className="banner">Mock data. BOOT_TOKEN is not set, so these numbers are made up.</p>}
      {!res.ok && <p className="banner bad" role="alert">Could not load OTP status: {res.error}</p>}
      {res.ok && (() => {
        const s = res.data;
        const locked = s.globalLockedUntilIso !== null || s.lockedClientCount > 0;
        return (
          <>
            <dl className="facts">
              <div>
                <dt>Seed</dt>
                <dd className={s.seedSet && s.seedValid ? "ok" : "failed"}>
                  {!s.seedSet ? "not set" : s.seedValid ? "set and valid" : "set but too short"}
                </dd>
              </div>
              <div>
                <dt>Locks</dt>
                <dd className={locked ? "failed" : "ok"}>
                  {s.globalLockedUntilIso ? `all codes locked until ${new Date(s.globalLockedUntilIso).toISOString().slice(11, 16)} UTC` : s.lockedClientCount > 0 ? `${s.lockedClientCount} client${s.lockedClientCount === 1 ? "" : "s"} locked` : "none"}
                </dd>
              </div>
              <div>
                <dt>Failed codes</dt>
                <dd>{s.globalFailsLastHour} in the last hour, {s.globalFailsLast24h} in 24 h</dd>
              </div>
              <div>
                <dt>Backup phrases left</dt>
                <dd className={s.backupCodesRemaining === 0 ? "failed" : s.backupCodesRemaining <= 2 ? "stale" : ""}>
                  {s.backupCodesRemaining} of {s.backupCodesTotal}
                </dd>
              </div>
            </dl>
            <UnlockForm locked={locked} />
          </>
        );
      })()}
    </>
  );
}
