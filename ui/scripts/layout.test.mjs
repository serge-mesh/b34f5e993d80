import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { chromium } from "playwright-core";
import { createServer } from "vite";

let demo;
let browser;
let baseURL;

before(async () => {
  demo = await createServer({ mode: "demo", logLevel: "error", server: { host: "127.0.0.1", port: 0 } });
  await demo.listen();
  baseURL = demo.resolvedUrls.local[0];
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  await demo?.close();
});

test("registered pages and their linked tabs share the desktop shell gutters and title typography", async t => {
  const page = await browser.newPage({ baseURL, viewport: { width: 1920, height: 1080 } });
  await page.goto("/queries");
  const record = new URL(await page.locator('main a[href*="record="]').first().getAttribute("href"), baseURL).searchParams.get("record");
  assert.ok(record);
  const detailPages = {
    "/alerts/$alertId": "/alerts/102",
    "/bundles/$bundleId": "/bundles/block-common",
    "/clients/$clientName": "/clients/emma-tablet",
    "/devices/$deviceKey": "/devices/emma-tablet",
    "/edges/$edgeId": "/edges/e-home",
    "/feed-providers/$providerId": "/feed-providers/hagezi",
    "/feeds/$feedId": "/feeds/manual-block",
    "/forward-zones/$zoneId": "/forward-zones/layout-zone",
    "/listeners/$listenerId": "/listeners/lan-dns",
    "/lookup-providers/$providerId": "/lookup-providers/q9",
    "/networks/$networkId": "/networks/home-lan",
    "/profiles/$profileId": "/profiles/kids",
    "/profiles/$profileId/devices": "/profiles/kids/devices",
    "/profiles/$profileId/trials/$bundleId": "/profiles/default/trials/block-social-trial",
    "/queries/$recordId": "/queries/" + encodeURIComponent(record),
    "/trust-stores/$storeId": "/trust-stores/home-ca",
    "/upstream-groups/$groupId": "/upstream-groups/cloudflare",
    "/upstreams/$upstreamId": "/upstreams/quad9-ecs",
  };
  await page.route("**/api/ui/v1/forward-zones/layout-zone", route => route.fulfill({
    json: { id: "layout-zone", zone: "example.test", group: "cloudflare", fallback: "none" },
  }));
  const paths = await page.evaluate(async () => {
    const { routes } = await import("/src/routes/index.ts");
    return routes.filter(route => route.options.component).map(route => route.options.path);
  });
  assert.ok(paths.includes("/edges") && paths.includes("/listeners/$listenerId"));
  const pages = new Set(paths.map(path => {
    const route = path.includes("$") ? detailPages[path] : path;
    assert.ok(route, "Add a demo example for " + path);
    return route;
  }));
  const routeCount = pages.size;
  assert.equal((await page.locator("main").boundingBox()).width, 1600);
  for (const route of pages) {
    await page.goto(route);
    await page.locator("main h1").waitFor();
    if (new URL(route, baseURL).searchParams.has("tab")) {
      await page.getByRole("tabpanel").first().waitFor();
    } else {
      const tabs = await page.locator('main a[role="tab"][href]').evaluateAll(links =>
        links.filter(link => link.pathname === location.pathname && new URL(link.href).searchParams.has("tab")).map(link => link.pathname + link.search)
      );
      for (const tab of tabs) pages.add(tab);
    }
    const positions = await page.locator("main").evaluate(main => {
      const bounds = main.getBoundingClientRect();
      const style = getComputedStyle(main);
      const expected = [bounds.left + parseFloat(style.paddingLeft), bounds.right - parseFloat(style.paddingRight)];
      const heading = main.querySelector("h1");
      const titleStyle = getComputedStyle(heading);
      const sections = [heading.closest("header") ?? main.firstElementChild, ...main.querySelectorAll('[role="tabpanel"]')];
      return {
        expected,
        actual: sections.filter(el => el.checkVisibility()).map(el => [el.getBoundingClientRect().left, el.getBoundingClientRect().right]),
        title: [titleStyle.fontSize, titleStyle.lineHeight, titleStyle.fontWeight],
      };
    });
    assert.deepEqual(positions.title, ["20px", "28px", "600"], route);
    assert.ok(positions.actual.length, route);
    for (const edges of positions.actual) assert.deepEqual(edges, positions.expected, route);
  }

  assert.ok(pages.has("/edges/e-home?tab=settings"), "Visited Edge Settings");
  t.diagnostic(`Checked ${routeCount} pages and ${pages.size - routeCount} linked tabs`);

  await page.goto("/profiles");
  const table = page.getByRole("table", { name: "Profiles", exact: true });
  const gaps = await table.evaluate(el => {
    const panel = el.closest("section");
    const frame = el.parentElement.getBoundingClientRect();
    const bounds = panel.getBoundingClientRect();
    return [frame.left - bounds.left, bounds.right - frame.right, frame.top - bounds.top, bounds.bottom - frame.bottom];
  });
  assert.deepEqual(gaps, [1, 1, 1, 1], "headerless table meets the four panel borders");
  await page.close();
});

test("chart headings, technical text and standalone status messages use the shared type scale", async () => {
  const page = await browser.newPage({ baseURL, viewport: { width: 390, height: 844 } });
  const typography = locator => locator.evaluate(el => {
    const style = getComputedStyle(el);
    return [style.fontSize, style.lineHeight, style.fontWeight];
  });

  await page.goto("/lookup-providers/q9?tab=activity");
  for (const [name, level] of [["On the edges", 2], ["Calls, timeouts and errors", 3]]) {
    assert.deepEqual(await typography(page.getByRole("heading", { name, level, exact: true })), ["15px", "22px", "600"], name);
  }
  const tick = page.locator(".recharts-cartesian-axis-tick-value").first();
  assert.equal((await typography(tick))[0], "12px", "chart caption");

  await page.goto("/browser-extension");
  assert.deepEqual(await typography(page.getByText("sha256sum", { exact: true })), ["12px", "16px", "400"]);
  await page.goto("/queries");
  const domain = page.locator("main td .font-mono").first();
  assert.ok(await domain.evaluate(el => getComputedStyle(el).fontSize === getComputedStyle(el.parentElement).fontSize), "inline domain inherits its size");

  await page.goto("/dnssec");
  assert.deepEqual(await typography(page.getByText("The audit is on.", { exact: true })), ["14px", "20px", "400"]);
  await page.close();
});

test("panel tables meet the border while filters, empty states and nested grids keep their gutters", async () => {
  const page = await browser.newPage({ baseURL, viewport: { width: 1440, height: 900 } });
  await page.goto("/feeds");
  const table = page.getByRole("table", { name: "Feeds", exact: true });
  const leftInset = locator => locator.evaluate(el => el.getBoundingClientRect().left - el.closest("section").getBoundingClientRect().left);
  assert.equal(await leftInset(table), 1);
  const filters = page.getByRole("search", { name: "Filter feeds" });
  assert.equal(await leftInset(filters), 17);
  await filters.getByRole("textbox").fill("no-such-layout-fixture");
  const empty = page.getByText("No feed matches.", { exact: true }).locator("..");
  assert.equal(await leftInset(empty), 17);

  await page.goto("/alerts/102");
  const counts = page.getByRole("table", { name: "Evidence counts per client", exact: true });
  const copies = page.getByRole("table", { name: "Evidence copies", exact: true });
  assert.ok(await leftInset(counts) > 1);
  assert.equal(await leftInset(copies), 1);
  await page.close();
});

test("dense tables fit on either side of the sidebar breakpoint and expose their folded details", async () => {
  const page = await browser.newPage({ baseURL });
  for (const [route, name, detail] of [
    ["/devices", "Seen devices", "MAC addresses"],
    ["/upstreams", "Upstreams", "TLS name"],
    ["/safety-checks", "Findings against warn-common", "Block entry"],
  ]) {
    await page.goto(route);
    const table = page.getByRole("table", { name, exact: true });
    for (const width of [640, 768, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      assert.ok(await table.evaluate(el => el.getBoundingClientRect().right <= el.closest("section").getBoundingClientRect().right), name + " at " + width);
      await table.getByRole("button", { name: /^More about / }).first().click();
      await table.getByText(detail, { exact: true }).filter({ visible: true }).waitFor();
      await table.getByRole("button", { name: /^Less about / }).first().click();
    }
  }
  for (const [route, width] of [["/lookup-providers", 640], ["/queries", 1024], ["/devices", 1280]]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto(route);
    const table = page.locator("main table").first();
    assert.ok(await table.evaluate(el => {
      const parent = el.parentElement.getBoundingClientRect();
      return el.getBoundingClientRect().right <= parent.right && document.documentElement.scrollWidth === innerWidth;
    }), route + " at " + width);
  }
  await page.close();
});

test("the profile selector, its popup and row actions stay within a phone viewport", async () => {
  const page = await browser.newPage({ baseURL, viewport: { width: 320, height: 720 } });
  await page.goto("/new/client");
  const select = page.getByRole("combobox", { name: "Profile", exact: true });
  const trigger = await select.boundingBox();
  const value = await select.locator("[data-slot=select-value]").boundingBox();
  assert.ok(value.x + value.width <= trigger.x + trigger.width && trigger.x + trigger.width <= 320);
  await select.focus();
  await page.keyboard.press("Space");
  const popup = await page.getByRole("listbox").boundingBox();
  assert.ok(popup.x >= 0 && popup.x + popup.width <= 320);
  await page.keyboard.press("Escape");

  await page.goto("/secrets");
  const replace = page.getByRole("button", { name: "Replace the value of github_token" });
  assert.ok(await replace.evaluate(button => {
    const cell = button.closest("td").getBoundingClientRect();
    const action = button.getBoundingClientRect();
    return action.left >= cell.left && action.right <= cell.right;
  }));

  const address = "2001:0db8:0000:0000:0000:ffff:ffff:ffff";
  await page.route("**/api/ui/v1/config-changes?*", async route => {
    const response = await route.fetch();
    const data = await response.json();
    data.items[0].source_ip = address;
    await route.fulfill({ response, json: data });
  });
  await page.goto("/history");
  const show = page.getByRole("button", { name: "Show the change", exact: true }).first();
  assert.ok(await show.evaluate(button => button.getBoundingClientRect().right <= button.closest("td").getBoundingClientRect().right));
  await show.click();
  await page.getByRole("button", { name: "Hide the change", exact: true }).first().waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  await page.setViewportSize({ width: 640, height: 900 });
  const history = page.getByRole("table", { name: "Changes to the configuration" });
  await history.getByRole("button", { name: /^More about / }).first().click();
  await history.getByText(address, { exact: true }).filter({ visible: true }).waitFor();
  await page.setViewportSize({ width: 768, height: 900 });
  await history.getByRole("columnheader", { name: "From address" }).waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 768);
  await page.close();
});

test("presets, a group's preset members and the new-group dialog fit a phone viewport (#12)", async () => {
  const page = await browser.newPage({ baseURL, viewport: { width: 400, height: 800 } });
  const fits = async what => assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 400, what);
  for (const tab of ["groups", "upstreams", "lookup", "feeds"]) {
    await page.goto(`/presets?tab=${tab}`);
    await page.getByRole("tabpanel").locator("[id]").first().waitFor();
    await fits(`/presets?tab=${tab}`);
  }
  await page.goto("/presets?tab=groups");
  await page.getByRole("list", { name: "Members it gives" }).first().getByText("one.one.one.one").first().waitFor();
  await fits("group preset members");
  await page.goto("/upstream-groups/quad9");
  const members = page.getByRole("list", { name: "Members from the preset" });
  await members.getByRole("button", { name: /^Include / }).first().waitFor();
  assert.ok(await members.evaluate(list => [...list.querySelectorAll("button")].every(b => b.getBoundingClientRect().right <= list.getBoundingClientRect().right)), "Leave out and Include stay inside their rows");
  await fits("group page");
  await page.goto("/upstreams/quad9-ecs");
  await page.getByRole("button", { name: /^Reset IP address/ }).waitFor();
  await fits("upstream page");
  await page.goto("/lookup-providers/q9?tab=settings");
  await page.getByRole("button", { name: "Upstream group", exact: true }).click();
  await page.getByRole("dialog", { name: "Choose an upstream group" }).getByRole("button", { name: "New upstream group" }).click();
  const dialog = page.getByRole("dialog", { name: "New upstream group" });
  await dialog.getByRole("radio", { name: "Quad9 (quad9)" }).waitFor();
  const box = await dialog.boundingBox();
  assert.ok(box.x >= 0 && box.x + box.width <= 400, "the new-group dialog stays in the viewport");
  // A preset's two-value parameter is the app's radio group, as the preset itself is chosen: rows
  // of the same height and border, inside the dialog.
  await dialog.getByRole("radio", { name: "Quad9 (quad9)" }).check();
  const transport = dialog.getByRole("group", { name: "Transport" });
  await transport.getByRole("radio", { name: "DNS over TLS" }).waitFor();
  const rows = async group => group.evaluate(el => [...el.querySelectorAll("input[type=radio]")].map(r => {
    const row = r.parentElement;
    const cs = getComputedStyle(row);
    return { height: Math.round(row.getBoundingClientRect().height), border: cs.borderTopWidth, radius: cs.borderTopLeftRadius, right: row.getBoundingClientRect().right };
  }));
  const params = await rows(transport);
  const presets = await rows(dialog.getByRole("group", { name: "Start from" }));
  assert.equal(params.length, 2);
  assert.ok(params.every(r => r.border === presets[0].border && r.radius === presets[0].radius), "the same border as the preset's choice");
  assert.ok(params.every(r => r.right <= box.x + box.width), "the parameter's rows stay inside the dialog");
  assert.equal(await transport.locator("[data-slot=segmented]").count(), 0);
  await page.close();
});

test("the secret picker is a dialog on a desktop and a full-height sheet at phone width, its long list scrolling (#122)", async () => {
  let page = await browser.newPage({ baseURL, viewport: { width: 1280, height: 900 } });
  await page.goto("/feed-providers/hagezi?tab=settings");
  await page.getByRole("button", { name: "Change the secret for Token" }).click();
  let dialog = page.getByRole("dialog", { name: "Choose a secret" });
  await dialog.getByRole("button", { name: /^github_token/ }).waitFor();
  let box = await dialog.boundingBox();
  assert.ok(box.width <= 520 && box.x > 300 && box.y > 0, "a centred dialog on a desktop");
  assert.ok(await dialog.getByRole("textbox", { name: "Search secrets" }).evaluate(el => el === document.activeElement), "the search box has the focus");
  await page.close();
  page = await browser.newPage({ baseURL, viewport: { width: 400, height: 800 } });
  await page.goto("/feed-providers/hagezi?tab=settings");
  await page.getByRole("button", { name: "Change the secret for Token" }).click();
  dialog = page.getByRole("dialog", { name: "Choose a secret" });
  await dialog.getByRole("button", { name: /^github_token/ }).waitFor();
  // Once it has opened (its zoom-in is over).
  await page.waitForTimeout(400);
  box = await dialog.boundingBox();
  assert.deepEqual([box.x, box.y, box.width, box.height].map(Math.round), [0, 0, 400, 800], "a sheet the screen's full height");
  const list = dialog.getByRole("list", { name: "Secrets" });
  const scrolls = await list.evaluate(el => el.scrollHeight > el.clientHeight && el.getBoundingClientRect().bottom <= window.innerHeight);
  assert.ok(scrolls, "the 50 secrets scroll inside the sheet");
  const add = await dialog.getByRole("button", { name: "New secret" }).boundingBox();
  assert.ok(add.y + add.height <= 800, "New secret stays in view");
  assert.ok(await dialog.evaluate(el => el.scrollWidth <= el.clientWidth), "nothing in the sheet is wider than the screen");
  await page.close();
});

test("a long edge name fits the page header and the expanded Query Log filter grid", async () => {
  const page = await browser.newPage({ baseURL, viewport: { width: 640, height: 900 } });
  const name = "Building network segment ".repeat(10).trim();
  await page.route("**/api/ui/v1/edges?*", async route => {
    const response = await route.fetch();
    const data = await response.json();
    const edge = data.items.find(edge => edge.id === "e-home");
    edge.name = name;
    await route.fulfill({ response, json: data });
  });
  await page.goto("/temporary-allows?edge=e-home");
  const edge = page.getByRole("combobox", { name: "Edge", exact: true });
  await edge.getByText(name, { exact: true }).waitFor();
  assert.ok(await edge.evaluate(el => {
    const heading = el.closest("header").querySelector("h1").getBoundingClientRect();
    const box = el.getBoundingClientRect();
    return box.left >= heading.right && box.right <= document.documentElement.clientWidth;
  }));

  await page.setViewportSize({ width: 1024, height: 900 });
  await page.goto("/queries");
  await page.locator("summary").filter({ hasText: "More filters" }).click();
  assert.ok(await edge.evaluate(el => el.getBoundingClientRect().right <= el.parentElement.getBoundingClientRect().right));
  await page.close();
});

test("feed collection filters survive reload and Back, and clearing restores the unfiltered URL", async () => {
  const page = await browser.newPage({ baseURL });
  for (const [path, name] of [
    ["/feeds", "Filter feeds by name, id or provider"],
    ["/feed-providers", "Filter providers by name, id, module or URL"],
  ]) {
    await page.goto(path);
    const input = page.getByRole("textbox", { name });
    await page.evaluate(() => {
      window.filterWrites = 0;
      const replace = history.replaceState.bind(history);
      history.replaceState = (...args) => { window.filterWrites++; return replace(...args); };
    });
    await input.pressSequentially("hagezi");
    await page.waitForURL(url => url.searchParams.get("q") === "hagezi");
    assert.equal(await page.evaluate(() => window.filterWrites), 1);
    const resultCount = page.getByRole("search").getByRole("status");
    const count = await resultCount.innerText();
    assert.match(count, /of/);
    await page.reload();
    assert.equal(await input.inputValue(), "hagezi");
    await resultCount.getByText(count, { exact: true }).waitFor();
    const link = page.getByRole("table").locator(`td a[href^="${path}/"]`).first();
    await link.click();
    await page.waitForURL(url => url.pathname.startsWith(path + "/"));
    await page.goBack();
    await page.waitForURL(url => url.pathname === path && url.searchParams.get("q") === "hagezi");
    assert.equal(await input.inputValue(), "hagezi");
    await input.focus();
    await input.evaluate(el => el.setSelectionRange(2, 2));
    await input.pressSequentially("12");
    assert.equal(await input.inputValue(), "ha12gezi");
    await page.waitForURL(url => url.searchParams.get("q") === "ha12gezi");
    assert.equal(await input.evaluate(el => el.selectionStart), 4);
    await input.fill(" ");
    await page.waitForURL(url => !url.searchParams.has("q"));
  }
  await page.goto("/feeds");
  const feedText = page.getByRole("textbox", { name: "Filter feeds by name, id or provider" });
  await feedText.fill("manual");
  const show = page.getByRole("combobox", { name: "Which feeds to show" });
  await show.click();
  await page.getByRole("option", { name: "Manual lists" }).click();
  await page.waitForURL(url => url.searchParams.get("q") === "manual" && url.searchParams.get("show") === "manual");
  await page.reload();
  assert.equal(await show.innerText(), "Manual lists");
  assert.equal(await feedText.inputValue(), "manual");
  await show.click();
  await page.getByRole("option", { name: "All feeds" }).click();
  await page.waitForURL(url => !url.searchParams.has("show"));
  await page.close();
});

test("Back discards a pending feed filter when only the list view changes", async () => {
  const page = await browser.newPage({ baseURL });
  await page.goto("/feeds");
  const table = page.getByRole("table", { name: "Feeds", exact: true });
  await table.getByRole("link", { name: "HaGeZi Light", exact: true }).waitFor();
  const rows = table.getByRole("row");
  const allRows = await rows.count();
  const show = page.getByRole("combobox", { name: "Which feeds to show" });
  await show.click();
  await page.getByRole("option", { name: "Manual lists" }).click();
  await page.waitForURL(url => url.searchParams.get("show") === "manual");

  const input = page.getByRole("textbox", { name: "Filter feeds by name, id or provider" });
  // Navigate in the same input event, before the debounce and without blurring the field.
  await input.evaluate(el => el.addEventListener("input", () => queueMicrotask(() => history.back()), { once: true }));
  await input.fill("ha");
  await page.waitForURL(url => url.pathname === "/feeds" && !url.search);
  await show.getByText("All feeds", { exact: true }).waitFor();
  assert.equal(await input.inputValue(), "");
  assert.equal(await rows.count(), allRows);
  await page.goForward();
  await show.getByText("Manual lists", { exact: true }).waitFor();
  assert.equal(await input.inputValue(), "");
  await page.close();
});

test("feed filters wait for IME composition to finish", async () => {
  const page = await browser.newPage({ baseURL });
  await page.goto("/feeds");
  const input = page.getByRole("textbox", { name: "Filter feeds by name, id or provider" });
  await input.focus();
  const ime = await page.context().newCDPSession(page);
  for (const text of ["に", "にほ"]) {
    await ime.send("Input.imeSetComposition", { text, selectionStart: text.length, selectionEnd: text.length });
  }
  // Keep the composition open beyond the URL debounce interval.
  await page.waitForTimeout(300);
  assert.equal(new URL(page.url()).searchParams.has("q"), false);
  await ime.send("Input.insertText", { text: "日本" });
  await page.waitForURL(url => url.searchParams.get("q") === "日本");
  assert.equal(await input.inputValue(), "日本");
  await page.close();
});

test("Back abandons an active IME composition and restores the previous feed filter", async () => {
  const page = await browser.newPage({ baseURL });
  await page.goto("/feeds?q=manual");
  const show = page.getByRole("combobox", { name: "Which feeds to show" });
  await show.click();
  await page.getByRole("option", { name: "Manual lists" }).click();
  await page.waitForURL(url => url.searchParams.get("show") === "manual");
  const input = page.getByRole("textbox", { name: "Filter feeds by name, id or provider" });
  await input.focus();
  await input.evaluate(el => el.select());
  const ime = await page.context().newCDPSession(page);
  await ime.send("Input.imeSetComposition", { text: "に", selectionStart: 1, selectionEnd: 1 });
  assert.equal(await input.inputValue(), "に");
  await page.goBack();
  await show.getByText("All feeds", { exact: true }).waitFor();
  await ime.send("Input.insertText", { text: "日本" });
  assert.equal(await input.inputValue(), "manual");
  assert.equal(new URL(page.url()).search, "?q=manual");
  await input.fill("hagezi");
  await page.waitForURL(url => url.searchParams.get("q") === "hagezi");
  await page.close();
});

test("desktop object links, numeric columns and primary actions use the same presentation", async () => {
  const page = await browser.newPage({ baseURL, viewport: { width: 1440, height: 900 } });
  for (const [path, tableName] of [["/feeds", "Feeds"], ["/bundles/block-common", "Bundle feeds"]]) {
    await page.goto(path);
    const table = page.getByRole("table", { name: tableName, exact: true });
    const link = table.getByRole("link", { name: "Manual block", exact: true });
    assert.equal(await link.evaluate(el => getComputedStyle(el).textDecorationLine), "underline");
    const heading = table.getByRole("columnheader", { name: "Entries", exact: true });
    assert.equal(await heading.evaluate(el => getComputedStyle(el.closest("table").tBodies[0].rows[0].cells[el.cellIndex]).textAlign), "right");
  }
  for (const [path, name] of [["/edges", "Add edge"], ["/listeners", "New listener"], ["/profiles", "New profile"]]) {
    await page.goto(path);
    const action = page.locator("main header").getByRole("link", { name, exact: true });
    assert.equal((await action.boundingBox()).height, 36, name);
  }
  for (const [path, title] of [
    ["/devices/emma-tablet", "Decisions over time"],
    ["/profiles/default/trials/block-social-trial", "Would have blocked over time"],
  ]) {
    await page.goto(path);
    const heading = page.getByRole("heading", { name: title, level: 2, exact: true });
    assert.deepEqual(await heading.evaluate(el => {
      const frame = el.closest("section"), header = el.getBoundingClientRect(), panel = frame.getBoundingClientRect();
      const css = getComputedStyle(frame);
      return [header.left - panel.left, header.top - panel.top, css.borderRadius, css.boxShadow];
    }), [17, 15, "8px", "none"], title);
  }
  await page.close();
});

test("linked Settings tabs stay visible and the resolver choice labels both its parts", async () => {
  const page = await browser.newPage({ baseURL });
  for (const width of [1024, 390]) {
    await page.setViewportSize({ width, height: 850 });
    await page.goto("/settings?tab=export");
    await page.getByRole("heading", { name: "Back up this instance", exact: true }).waitFor();
    const active = page.getByRole("tab", { selected: true });
    assert.equal(await active.innerText(), "Backup and recovery");
    assert.ok(await active.evaluate(el => {
      const tab = el.getBoundingClientRect(), list = el.parentElement.getBoundingClientRect();
      return tab.left >= list.left - 1 && tab.right <= list.right + 1;
    }), "selected tab at " + width);
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.reload();
  await page.getByRole("heading", { name: "Back up this instance", exact: true }).waitFor();
  await page.setViewportSize({ width: 320, height: 844 });
  await page.waitForFunction(() => {
    const tab = document.querySelector('[role="tab"][aria-selected="true"]');
    return tab && tab.getBoundingClientRect().right <= tab.parentElement.getBoundingClientRect().right + 1;
  });
  // A choice with a field under it (core's resolver, #11): the summary's link lands on the field
  // under the choice, which keeps its own description; a draft survives leaving the tab.
  await page.goto("/settings?tab=feeds");
  const mode = page.getByRole("combobox", { name: "Resolver for Picket's own lookups", exact: true });
  assert.ok(await mode.getAttribute("aria-describedby"));
  await mode.click();
  await page.getByRole("option", { name: "A shared upstream group", exact: true }).click();
  const picker = page.getByRole("button", { name: "Upstream group core asks", exact: true });
  await page.getByRole("button", { name: "Save settings", exact: true }).click();
  await page.getByRole("link", { name: "Resolver for Picket's own lookups", exact: true }).click();
  assert.ok(await picker.evaluate(el => document.activeElement === el));
  assert.equal(await mode.getAttribute("aria-invalid"), null);
  await picker.click();
  await page.getByRole("dialog", { name: "Choose an upstream group" }).getByRole("button", { name: /^Cloudflare/ }).click();
  await page.setViewportSize({ width: 1280, height: 900 });
  for (const name of ["Password", "Backup and recovery"]) {
    await page.getByRole("tab", { name, exact: true }).click();
    await page.getByRole("link", { name: "Feeds", exact: true }).click();
    const confirm = page.getByRole("alertdialog", { name: "Discard your changes?" });
    await confirm.getByRole("button", { name: "Keep editing" }).click();
  }
  await page.getByRole("tab", { name: /^Downloads and lookups/ }).click();
  await page.getByRole("button", { name: "Save settings", exact: true }).click();
  await page.getByRole("list", { name: "Upstreams of Cloudflare", exact: true }).waitFor();
  await page.waitForFunction(() => !document.querySelector("[data-slot=error-summary]"));
  await page.close();
});

test("phone actions, badges and provider timestamps stay in their own table cells", async () => {
  const page = await browser.newPage({ baseURL, hasTouch: true });
  for (const width of [320, 390]) {
    await page.setViewportSize({ width, height: 844 });
    for (const [path, name, selector] of [
      ["/edges?tab=waiting", "Keys waiting for approval", "td a, td code, td button"],
      ["/profiles", "Profiles", 'td [data-tone], td a[aria-label^="Duplicate"]'],
      ["/feed-providers/hagezi?tab=activity", "Provider checks", "td:first-child > span, td [data-tone], td button, tr[data-slot=row-detail] dd"],
    ]) {
      await page.goto(path);
      const table = page.getByRole("table", { name, exact: true });
      const targets = table.locator(selector);
      await targets.first().waitFor();
      if (name === "Keys waiting for approval") {
        const action = table.getByRole("link", { name: /^Review and approve key / }).first();
        const lines = await action.evaluate(el => {
          const text = document.createRange();
          text.selectNodeContents(el);
          return text.getClientRects().length;
        });
        assert.ok(lines <= 2, "Approval action wraps to " + lines + " lines at " + width);
      }
      if (name === "Profiles") {
        const duplicate = table.getByRole("link", { name: "Duplicate Default", exact: true });
        assert.ok((await duplicate.boundingBox()).height >= 36);
      }
      if (name === "Provider checks") {
        const failed = table.getByRole("row").filter({ has: page.getByText("Failed", { exact: true }) }).first();
        const more = failed.getByRole("button", { name: /^More about / });
        await more.focus();
        await page.keyboard.press("Enter");
        await table.locator('tr[data-slot="row-detail"]').waitFor();
      }
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width, path);
      const overflow = await targets.evaluateAll(els => {
        const bounds = (el) => {
          const box = el.getBoundingClientRect(), css = getComputedStyle(el);
          return [box.left + parseFloat(css.paddingLeft) + parseFloat(css.borderLeftWidth),
            box.right - parseFloat(css.paddingRight) - parseFloat(css.borderRightWidth)];
        };
        const outside = (rect, [left, right]) => rect.width > 1 && (rect.left < left - 0.5 || rect.right > right + 0.5);
        return els.filter(el => {
          if (!el.getClientRects().length) return false;
          const range = document.createRange();
          range.selectNodeContents(el);
          const content = [...range.getClientRects()];
          const cell = bounds(el.closest("td"));
          if ([...content, ...el.getClientRects()].some(r => outside(r, cell))) return true;
          return el.matches('[data-tone], a[data-slot="button"]') && content.some(r => outside(r, bounds(el)));
        }).map(el => el.getAttribute("aria-label") ?? el.textContent);
      });
      assert.deepEqual(overflow, [], name + " at " + width);
    }
  }
  await page.close();
});

test("the Queues demo opens a queue detail using the selected drop window", async () => {
  const page = await browser.newPage({ baseURL });
  await page.goto("/system/queues?window=6h");
  const table = page.getByRole("table", { name: "Background queues" });
  const ready = table.getByRole("columnheader", { name: "Ready", exact: true });
  assert.deepEqual(await ready.evaluate(el => {
    const cell = el.closest("table").tBodies[0].rows[0].cells[el.cellIndex];
    const style = getComputedStyle(cell);
    return [style.textAlign, style.fontVariantNumeric];
  }), ["right", "tabular-nums"]);
  await table.getByRole("link", { name: "Heavy lane" }).click();
  const detail = page.getByRole("dialog", { name: "Heavy lane" });
  await detail.getByRole("heading", { name: "Heavy jobs" }).waitFor();
  await detail.getByText("Over the last 6.0 h.", { exact: true }).waitFor();
  assert.equal(new URL(page.url()).searchParams.get("window"), "6h");
  await page.keyboard.press("Escape");
  await detail.waitFor({ state: "hidden" });
  await page.close();
});
