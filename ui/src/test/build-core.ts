import type { Route } from "./mock-api";

/**
 * core's bundle build (compiler/mod.rs): `building` from the request until the build ends (a
 * running or waiting build, `busy`), then the status and time of the build that ended.
 */
export function buildCore(fixtures: Record<string, unknown>, opts: { endsAtOnce?: boolean } = {}) {
  const st = { building: false, built_at: "2026-11-23T10:40:34.925464Z", status: "ok" };
  const finish = () => {
    st.building = false;
    st.built_at = "2026-11-24T09:00:00.000000Z";
  };
  const routes: Route[] = [
    {
      method: "POST",
      path: "/bundles/block-common/build",
      status: 202,
      body: () => {
        st.building = true;
        // A build that ends before the answer reaches the page.
        if (opts.endsAtOnce) finish();
        return { queued: true };
      },
    },
    { method: "GET", path: "/bundles/block-common/status", body: () => ({ ...(fixtures["/bundles/block-common/status"] as object), ...st }) },
  ];
  return { st, finish, routes };
}
