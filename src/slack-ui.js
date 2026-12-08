// Slack UI builders, renderers (container + classic fallback), icons, response_url, and Slack Web API helpers.

import { accountLabel, menuAccounts } from "./accounts.js";
import {
  CARD_ACTIONS,
  EVENT_CATALOG,
  FAILURE_EVENTS,
  FOOTER_LABEL_WIDTH,
  MACHINE_ID,
  MAX_CARD_CHILDREN,
  MAX_TEXT,
  MAX_TITLE,
  MENU_BLOCK_ID,
  ORG_ID,
  PICK_ACTION_ID,
  REASONS,
  STOP_CONFIRM,
  asText,
  cut,
  esc,
  field,
  safeCode,
  safeLog,
  whenText,
} from "./config.js";
import { b64ToBytes } from "./crypto.js";
import { durationText } from "./instabox.js";

/** @typedef {import("./config.js").Env} Env */
/** @typedef {import("./config.js").AccountsData} AccountsData */
/** @typedef {import("./config.js").View} View */

export const TTL_BLOCK_ID = "ib_ttl";
export const TTL_ACTION_ID = "ib_ttl_pick";

// ------------------------- EVENT VIEW-MODEL ----------------------------------

/** @param {string} type */
export function metaFor(type) {
  const known = EVENT_CATALOG[type];
  if (known) return known;
  return {
    title: type || "Unknown event",
    icon: "info",
    kind: type.startsWith("snapshot.") ? "snapshot" : "sandbox",
    collapsed: false,
  };
}

/** "`prev` → *state*" @param {any} d */
export function stateText(d) {
  if (!d.state) return "-";
  return d.previousState ? `\`${safeCode(d.previousState)}\` → *${esc(d.state)}*` : `*${esc(d.state)}*`;
}

/** "prev → state" (plain) @param {any} d */
export function statePlain(d) {
  if (!d.state) return "";
  return d.previousState ? `${d.previousState} → ${d.state}` : String(d.state);
}

/** @param {any} d @param {any} obj */
export function findError(d, obj) {
  return d.error ?? d.lastError ?? obj.lastError ?? null;
}

/**
 * @param {any} ev  parsed InstaBox event
 * @param {Env} env
 * @param {AccountsData} accounts
 * @param {any} [machineRow]
 * @param {string | null} [dbStatus]
 * @returns {View}
 */
export function buildView(ev, env, accounts, machineRow = null, dbStatus = null) {
  const type = String(ev.type ?? "");
  const meta = metaFor(type);
  const d = ev.data ?? {};
  const isSnapshot = meta.kind === "snapshot";
  const isTest = meta.kind === "test";
  const obj = (isSnapshot ? d.snapshot : d.sandbox) ?? {};
  const name = obj.name ?? obj.id ?? "unknown";
  const account = accountLabel(accounts.orgNames, ev.orgId);

  /** @type {any[]} */
  const fields = [];
  /** @type {any[]} */
  const body = [];
  /** @type {string[]} */
  const subtitleParts = [account];

  if (isTest) {
    subtitleParts.push("relay working");
    body.push({
      type: "section",
      text: { type: "mrkdwn", text: "*Relay is working.* Events from this account will show up here." },
      fields: [field("When", whenText(ev.createdAt))],
    });
  } else if (isSnapshot) {
    subtitleParts.push(String(name));
    fields.push(field("Snapshot", `\`${safeCode(name)}\``));
    if (obj.status && type !== "snapshot.deleted") {
      fields.push(field("Status", `\`${safeCode(obj.status)}\``));
      subtitleParts.push(String(obj.status));
    }
    if (obj.sourceSandboxId) fields.push(field("Source sandbox", `\`${safeCode(obj.sourceSandboxId)}\``));
    fields.push(field("When", whenText(ev.createdAt)));
    body.push({ type: "section", fields });
    if (obj.description) {
      body.push({
        type: "section",
        text: { type: "mrkdwn", text: `*Description*\n${cut(esc(obj.description), MAX_TEXT)}` },
      });
    }
  } else {
    subtitleParts.push(String(name));
    if (d.state) subtitleParts.push(statePlain(d));

    const purpose = String(machineRow?.purpose ?? "").trim();
    const project = String(machineRow?.project ?? "").trim();
    const notes = String(machineRow?.notes ?? "").trim();

    fields.push(field("Sandbox", `\`${safeCode(name)}\``));
    fields.push(field("State", stateText(d)));
    if (d.reason) fields.push(field("Why", esc(REASONS[d.reason] ?? d.reason)));
    fields.push(field("When", whenText(ev.createdAt)));
    fields.push(field("Project", project ? cut(esc(project), 1900) : "-"));
    fields.push(field("Purpose", purpose ? cut(esc(purpose), 1900) : "_No purpose set - use /note_"));
    if (notes) fields.push(field("Notes", cut(esc(notes), 1900)));

    body.push({ type: "section", fields });
    if (obj.metadata && Object.keys(obj.metadata).length > 0) {
      body.push({
        type: "section",
        text: {
          type: "mrkdwn",
          text: cut(`*Metadata*\n\`\`\`${safeCode(JSON.stringify(obj.metadata))}\`\`\``, MAX_TEXT),
        },
      });
    }
  }

  const errorValue = findError(d, obj);
  if (FAILURE_EVENTS.has(type) || errorValue) {
    const detail = errorValue ? safeCode(asText(errorValue)) : "no error text in payload";
    body.push({
      type: "section",
      text: { type: "mrkdwn", text: cut(`*What went wrong*\n\`\`\`${detail}\`\`\``, MAX_TEXT) },
    });
  }

  const buttons = buildActionsBlock(env, accounts, ev.orgId, obj.id, name, account, actionNamesFor(type, d));
  if (buttons) body.push(buttons);

  return {
    title: cut(meta.title, MAX_TITLE),
    subtitle: cut(subtitleParts.join("  ·  "), MAX_TITLE),
    icon: meta.icon,
    collapsed: meta.collapsed,
    body: body.slice(0, MAX_CARD_CHILDREN),
    footer: buildFooter(ev, type, isSnapshot, obj, dbStatus),
    fallback:
      `${meta.title}: ${isTest ? "test" : name} [${account}]` + (d.state ? ` (${statePlain(d)})` : ""),
  };
}

/** aligned "key : value" lines, easy to copy
 * @param {any} ev @param {string} type @param {boolean} isSnapshot @param {any} obj @param {string | null} [dbStatus] */
export function buildFooter(ev, type, isSnapshot, obj, dbStatus = null) {
  /** @type {[string, unknown][]} */
  const rows = [
    ["type", type],
    [isSnapshot ? "snapshot" : "sandbox", obj.id],
    ["org", ev.orgId],
    ["event", ev.id],
  ];
  if (dbStatus) rows.push(["db", dbStatus]);
  const lines = rows
    .filter(([, value]) => value)
    .map(([label, value]) => `${label.padEnd(FOOTER_LABEL_WIDTH)}: ${safeCode(value)}`);
  return { type: "context", elements: [{ type: "mrkdwn", text: `\`\`\`${lines.join("\n")}\`\`\`` }] };
}

// ------------------------- SLACK RENDERERS -----------------------------------

/** Preferred: collapsible container card with a status icon.
 * @param {View} view @param {string} iconUrl */
export function renderContainer(view, iconUrl) {
  const collapsed = view.defaultCollapsed !== undefined
    ? Boolean(view.defaultCollapsed)
    : !view.isError && view.icon !== "error";
  return {
    text: view.fallback,
    blocks: [
      {
        type: "container",
        title: { type: "plain_text", text: view.title },
        subtitle: { type: "plain_text", text: view.subtitle },
        icon: { type: "image", image_url: iconUrl, alt_text: view.title },
        is_collapsible: true,
        default_collapsed: collapsed,
        child_blocks: [...view.body, view.footer].slice(0, 10),
      },
    ],
  };
}

/** Fallback if Slack rejects the container block: ordinary blocks, same content.
 * @param {View} view */
export function renderClassic(view) {
  return {
    text: view.fallback,
    blocks: [
      { type: "header", text: { type: "plain_text", text: view.title } },
      { type: "section", text: { type: "mrkdwn", text: `_${esc(view.subtitle)}_` } },
      ...(view.classicBody ?? view.body),
      view.footer,
    ],
  };
}

/** Renders one or more views as container blocks in a single Slack message (max 50 blocks).
 * @param {View | View[]} viewOrViews @param {string} base */
export function renderContainers(viewOrViews, base) {
  const views = Array.isArray(viewOrViews) ? viewOrViews : [viewOrViews];
  return {
    text: views[0]?.fallback ?? "InstaBox",
    blocks: views
      .slice(0, 50)
      .map((v) => renderContainer(v, `${base}/icon/${v.icon}.png`).blocks[0]),
  };
}

/** Renders one or more views as classic blocks in a single Slack message (max 50 blocks).
 * @param {View | View[]} viewOrViews */
export function renderClassics(viewOrViews) {
  const views = Array.isArray(viewOrViews) ? viewOrViews : [viewOrViews];
  return {
    text: views[0]?.fallback ?? "InstaBox",
    blocks: views.flatMap((v) => renderClassic(v).blocks).slice(0, 50),
  };
}

// ----------------------------- ICONS -----------------------------------------

/** @type {Record<string, string>} */
const ICONS_B64 = {
  started:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEUttXwAAAD4/PowvIExtXoxw4YttnwA//8ttXwA/39V/6oAf38xvIRkyZ+o4MkuvIA7LSr5AAAAEHRSTlP+AP/6D/+YAV8CAwIo//9mBPfLUgAAAslJREFUeNqNVV1IVEEU/u7M3XR1rR10Fay1ZSnqZeUuaQiR2Y9P9eBqhQRBEgVGD0kvRUERSU9CEOhDCdprlCv5llRWQvlDV8VcBcU0csnUNJd+trvbw+56596dy3pehnPON+d8M3POHMrsSbk84eiPDwO4+OHt6qHllJkgKY3t0RNlSwpAP5b1dw20puwSS6xUq+ypeZo0lkffuRU16bADAHLOxJcLXqV2fV0MjUbag3wEZcI9CF7qSh9oHIBiNQqj1KxC1VPc8jtCJsC0a/ofAIAxxq4XKkgT2tDGGGNgjBVJFyCQ084mxhgBsOZaFAG6AjsByAAqdj0UAaKRuwmS9Ht+SATA1KnsMGSg5csNoR/RX5MAtcd7FxbEAGRtD2UTyHfcFn6M7q0CQctK0AoQXZkEinopLEUZbKLbnhwLWQKW/lTgSpWul6Yh5CwyUq2r6z4z4GQeejgKXu+8mcRxqWCHqgOAGdOTVhLiMVi8qkElHqnqhyECHISHUInAuAXrGq9pIEfNxCOzvFZG5tLOfoRXSkgs/f54orMS5XJ6kytHVCGa4Ak4oioRPlJEv3MxAJH5DAAczADI3bgMWeh36PuIsOAec8c8J/A/03t5iywg0cf1gYeUpBPk+2SOxrnHYwAQm+LRYQLT3+FwGkoO5JPH6gAAQM6SmKE+MGMMGJslHWO84aWJsC8Hh5u5evCZGdUXZGw9FBfWWHe3raEzY/uDdTZbA+qLGcFVZpnDxvaA2mN9ktUn5v/5OptAaqm1irB70glqx4uBavEnZNsnhyEDms8lDhB4riWK9n23kKYt92ayaLd+E4YIdDmTZf/3WrdooOTe69iYWbfXhoNpDD//3tRQSxS15ssvN/rr/GMqP1jX6pdchWE9f233+KPg5kZzqm+0xjf2PFqnALRcGbnvblXN3d123tYzlK8Cmn/oQGD/pZT9P5RbygZoKMnlAAAAAElFTkSuQmCC",
  stopped:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEXT1NiWmZ+Kj5h/f3+Lj5j///+Ok5x/f7F/f/9Vqqq9wMWJjpcAAAD+/v6MkZqTmaNI64tiAAAAEHRSTlP/FpgDYAHXBQID//4A//z/S4qjsQAAAqtJREFUeNqNlkFIFGEUx//z5kuZRJlDHaJAQYRSNjd2a9UkFrxkpFiXSiMKuunWhoZYFy9WoNGECHXqklmHQiqyqGgUDYMd2GUPQRAUKQURTHoYN2fdDs63O64zX73Tx/f/zfvem+/NeyMl4NjwZetYRetgeqWnclV7dIJvM74Yujo39kk1DTQYub62Z61Tzr7keLCUw53aryQAQN5ndQ3HtQ2AdffFZzvJvUGOVt/v19xA/EadSwfkaHu/4gKstQtv3Dogh2urtEKQH2YS+gYdWWN+AQBAADByYLJIB+yy8684kJmNvcUmS7xv1hxg9EECHmZ073GAhZjuBdjvD61nYeUaPQGwmKqBAadCPZ467HkDkBLWWsDwBhDaW6UR1i6V++hIlX4BQ1dI9wPslAHKbL8HX/tzXCP7drk/kNqhS6ffJfk1hQo34WzJy9uYHuZ6sJCMzMEWg+2s5JvpxbPOcutv03lq6ak0Xcs91GTzHjI/nLV8hiSVnxBwRc8XkkrPTQgsd5AeQmhXKJgU6VmZvoo9VFBODJgUFQOMOsTAFgqIgTQlxUCW8A+joFiXKS0GAjQpBlZJFwM2SWJApUoxsERJYRpylk6KPVyjo6pIl+Yox0su6aq9knzJmVIk0uYct3IkD3QPOldUd5Mt8pLK7n9diI1fYUW769OTg16fnjQtNfq/TBYziV1c9k+i/nuUSn+e8wdKnsQJ499865bVd4FAt3zPqM9UgUHp8GuDKBkvAwMmfBtpg6pBSgDx5RFPIJJS1nv1rlHPMFnTjNPMY51hzz479tEBSptHWzbr4abZeH5m6TOPi+NkNQssP5IQ6Q0XVZ4cauhzTV4lPsaCRWNxQikMNeD6nWoWdOvVAwP/OZr5cFeGXs7tnm8xDYSkXO/U5uHu+3vwF7F452xKL6ewAAAAAElFTkSuQmCC",
  suspended:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEVUpv9Oo/9Knv8A//9Knv8tf//R5v90f/8AAP87sv9///+Xx/8/mf9Jnf8AAAD8/f+g2vW/AAAAEHRSTlP5FZgBYAP/AwEEAv///gD/pkxOZQAAAmhJREFUeNqVlk1oE0EUx//7HCu1jBWlB6Gidf0gWnVJCyKaWD9AxAqhl4BS7KV4ELQHUTwUPHhRPMSDB1vUUFHIwQ8oHgSVkK30koRFixddDPgBpaakDCUmxsbDZuMm3Z3V/2WYeb/9vzezy7xV5lHTyRfFvWvmoGNg08bYozP2smIDR1+r7TnAhApQu7ntYxNQbN3+A2ZtUcXhJyOxBqAUnZnnhm0LoXWlxkcAAGStXHnsjIMbn8+fczr8+nko74gDEMHOa5G6Q/nt2aY4ePZ7f7wODPQmm+IArxzrsIHFr2ETy2TOhCM1IDqVh4uyp4YtoLw1bLgBfOZIHCDg93VXAyB7wgAYsH+L4Q7wD5MAoaQn4aFKKAZC+Tb3AozWOBhCXhkAbppgiz3P4KlKb4CW/mZQVQ0AhKrWc2zIUfRA/f1Uq7MaIB5Uqzl77eGwcn/iXm0SLAALeZQCwIJ9Mju+0cskJKrcoptcBhgJUiDVWtojB94TN2RxbpAqd+ihnBxYIvjI38GQA5xCckD3d/AtUpPHBelyIOTvsNmnBP8ifR1MOZAhIa1SaPRO7rCbqnKgQJeFLK5F2fHZ5mecE3aJxky7yjSADLDaGqwaM2Msoeyyt6wAJsCtwdJggdGFehFmwwAAWkeAtWX6vGtkaU7Qg55HJdQQCC0XPTeqFYfAsGqfZw6mcxAwPeGRQ+wcBRiw4up6dyD4JQEQ0PIp5Wohut8MWbd94qCrRXByvNYO2jpTLpeA2p16bnecp+m+ZUkEezX3700NK0enGj89ofVPR5x988bpdU5CaF137v5fa/Zv7p6/B38AynnVsbl5lEwAAAAASUVORK5CYII=",
  error:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEXiHVrtEWPypb3hHVr/BQXhHln40Ny/AD/nUH5/AH+qAFX/AKr/AP/gHloAAAD+/f75svYDAAAAEHRSTlP7EP+YAWD/BP8CAwMB/gD/3zP4+QAAA1dJREFUeNqNlkFoHGUUx38zO0lI6VeEHHIIDYYxLSi7+VwJhsRpFPSkxWKhFwmN5FxczM2bNz1Il148SHBhEbEQCCyeZKEwptiD4WO3io0ZCSh42kV4zaYxbvEw3+zMbras77Jv33v8/+/N9//mjdPG2o27J4XZ/TAIN2bzpRt3k7CTFFzfrt3e1gYQdWn64aV9G/fs78n25SeIaINo9RMb++VSH4K03qqjI1vtK174vmgAcOPQ1nSdIMkThRx89IBMwcnG2wSGnqmQr18tpxSd5dWqyuQB0T+fv1VJmlzbfXEgjzKna78kU3SiqxIxYMrP/b5eiXtY2zWKM2a6a/fjJjvB1UGCmGS3uQ5OG3EvRgwz/8qhwYNg1QzNo744D05b+FcPrxD1BsaFov8sBH8KXILAjuBn2O0gD0O8zuY78T+NJMMmrvp1adGdeC8uFz5FM+D68yXnzUc1BeCPn3xQicdNXf3DpjNbrMc93ikfT2MA4avy8V8x1uKBt/mhApClYyandgCCoy6T1c8NwOmSey1Kh2wEGiTMp4NGY84fyXO+U4a5HYU+6oKlwL/iPPd3rzOQGUJuGuj16zgX7yUSWjAwV2e+C3IhOd/H3uv2IJRqAo0LLACFRCAy5jaThsI9Dep514C0giRa8HpaUvoIaARAIexFjaNIxhRuxq7MZGKe0f0Q/QAoJ6M2C5EBAJw+vc53gbl6VlUuI8wzWYo8QCNLoTxSxQZHXQAVH6rV7cgx3d6UBEUDokFNhb1gzpUeWpgHCs1EF1a/br4f4PBpP0TDu2fpRBaAQsQ80EiOWz12xV4SPW5AWlr2NKh1y+zrkZJzn8Z5ealsdRDuaZisxm1Gh+6Onw5aCA2ooJk+J/905MUZefXcb+7HFGbis5LVSerKrY+dP7eT6y+9d13qvrbotHXShJ+Ky7qyeKCcthRb0TPE4r/cMi7sRXp4XqIWeCi9Gg4vCH4M1egXqQu5L/VQDsl9q8GFc2FNhlSIXsnbt311RcvZAp2rLtuVdM6vqTMQYlZeqSQ7q7pybZBE9Fh1OV2LJ/+8W8kuNSTozKyX0q03sfUdoc7mef9B6f8tVrua1fhvl58o0cogWhk+2Sqb/t09cf1R7bZSBpTpW+7OqM+D/wDMCH5vt8GZ9wAAAABJRU5ErkJggg==",
  created:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEU1xfAAAAD3/P4b4/Y1xfBMy/E1xvFn//89vvoAf38/v79Vqv8AAP8Af/9/f/9VqqqNvaE3AAAAEHRSTlP+AP8PmP9gAgkCBAMBAgIDbtdTsAAAAlpJREFUeNqtlk1oE0EUx/87u00atOrYgmAlrUHXHDxs6weIaDZWQQUlFDy2lPRcEMGj4MGjlIAnL8GLp4LUiyc/oh7sQXQJUm0lumrVKLEJGG2+NvWQj53Zzu4q+C67s+83b9/7M2/fShRt27cUDG+5D+DkUDh1abbzWOoA6vLHc5n2vXI0m0y370n7Glre29fxo/F4PJ3iI2wekJ+DtTHjoc5GuPaZ9+PB+TNshCCiGR6AcgWpLkAmi7fgtADdaXYANVfARouPpgHIIYBcf2cKgBVzsNRKcs90RuBHQz3RqmLT2f0Q2tPb84AcAllYFAPNQ1iAHMJE2BAD+PLKAmi4H6428oESWLvdge0GJDolEMkWq6aQyIx7hFqkIu2wOBUvYI5TU5OjfXnmwfjLrwOrzPpTlTQ1docBWOxaNklyQ4oJNgmVXIWnVYjkDWwju7yBJwQ+RjRvv0xMb6ApeMU8t7KLSGRZBevdd9iasPu2xt44ehM9blX4lvn/gLpvBE7SZlcMSc/Ypw31LIADgH3uFMXeNQcgAqDOSUmGfXIkhjdg+Ze54u0/Tta9gZLfqe6V86fZNCmAZ2z3lh1laECTK2LY0bw9CV6nuIb+G14pHBmRe4ei7loFKj9ABw+6Bxi7Swnk9+7AqgaJwv0jFaA1SBTBRsEFiOspEECZ0cV+5bUOKMCvezkxcGw00RoHxXRe1MJK9XupBawvLv0WALFTj9oDBcVJgViBcqH0N0OtdaqrqcvOABM31/5psJa/5Q6z/ukXszrfemvq259dvZTYneRF5/R3+z34AwtjpvblotmUAAAAAElFTkSuQmCC",
  deleted:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEWWmZ+Lj5iKjpeRlp/h4uR/f7F/f/9VqqqJjpcAAACNkpv9/f2TmaJ/f3////+LkJna1ZtPAAAAEHRSTlMWYKDc/wUCA/4A/P//AwGPFFAv9AAAAsRJREFUeNqNVl1IFFEYPfPNlcpYsyzBkm1aZfHnoT8xorDNJRdLMaIiIvFBA6sNfFGQEIKI6IcQWS0JIhCCKMQgMoNsyKICI3vIQNZlHCoQAk2zHxxme9i5y+w6d+p7mZl7zpzz3e9+d+5IvbCi5hFr+l7Vov95MPVWfbWLD0ucEBr6dGFQ0WLwkdn9pqv1ahqBGc07O2MaAIB8v85eDqgWYF1q/PeNYeslM0pP/f0WQ64FAFQMnDA0JCM+5TlZaCbkEgKDt+w4YKr3wgFbDmMP+1WkBlu3ICcVassH0nEYKxs/ckJGQf0wlkR03HfQSvJA0aK2lICpMx25CYX5etUBhzG+OWHBhkbhGM+uBQAGhHPCzgTj5uAKSL1sfn3MmQBfw5hKmK/0CnDohVvA0C5yAIzIe7CM1xMiB2C6I0pzL4QOgJ6vSNMb72hCAv30krJWjMPcO0ejLg6A/k72B2ddCAs9RIqbAily5gY3BUSlzNuam0IuZbvhMCW2JrkyKQiv7iZmcrHUgiuWsMayrRFv/nkbHg/xnSdd4RIjLXYFj5aQUIgXkqXg4E868UmYgmkQ/hHJSguYRDpvr05HgpcG+MRTluT3ISu3RcbH9boZe25eixBn3NtU7KUkPilFZjus2xSLeLLzada9YeJU7V6GbtrjrvCDTPeG0Whflxsh7zAry3EjeLeT9s0lCXqeJedXlYqzkPvusqxtEy4OnzV5/5GRciGhqHiScOlxQISzcDsInmFd6BAdg1xrtgo9ikq/gIBIm8CDNVcDDDBCBY6fYgRXq4le9fQ5SrCSD1YzPzld5ihw45xFWJzsq1yKF5bEBv77SEJZW1PaklF5c9B2bhrVElPsa0aBuohq33EvjzUyxY77L+6G/WA1o8GGr6fiidanguXH8yrUFALMUPGyo5NbpRn4clZFeq63+tNPf9HvwV8LNeZiBlscNAAAAABJRU5ErkJggg==",
  snapshot:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEU1xfAAAAD7/v4b4/ZXzvKl5fg1xfA1xvFn//89vvoAf38/v79Vqv8AAP8Af/9/f/9+te3WAAAAEHRSTlP+AP8P//+YYAIJAgQDAQICp0+CnQAAAtZJREFUeNqVlk1IVFEUx3/vvnHUSPJmSFKajNRE9vEaokAQjZBqIUS4CKJQgjZRhC6DkKBNgSTtokRo0aZCcBO4sYKwFjKRylQoFpIm1Rszv3LGafHm3XdH3ys7q3PP/b//Pefcc+55hiQruxMFFQfuAReLKtpvXHfNhguIvv95rjurh/d8au1YBdgwv+s1nrR1dTfnAIpK8t6gy4WeQQsA4azvfsnd58H5Gp2hgOPduQDCt2lXAHHFvsNqyZdl4y4gOjbNWmmJdABmIYj7c3EfwEhiW9Jh8CdwKaQs72z23Sdc9lbKEKRu+hPw+0Q/GJKrPiG4gSyB3FFCoByckYJ0VTAgFseQwSdAvlwKici5YIalyIKxdUWPIVRPql9PRaUZ3TjlrRtWbHvm2IhneDcjVuq1/VGAwSaNcdx46LmQV55V9vcoW435YkEtTrmHffuhbFvMojlFsACxQrnZJlOXcI0nsRT4dCTSBNAQiexURlN4/sQxHwP0WaQ9z4VSDah2tF4oVp+JpKvWYmadX7YYcq0Z74hiMkBDE5DE8JxQ1bjEvgR56cm6BBObMnbWmlYMIUhCIwxDBpRrIuf2QnH0CNYCDMeZYICP5AIyAMm/AFIWmP3+gBQUQy9UgwEKJVRXWQzBclWsB2oxVXeFFJeTvj4vqVkGFdRL0qeyhRFnrwpc9GsRDDtaoxZJSugRpJ2CieuRGKXTes3GkhijetW2mAWqaFeOTjFp2zaYrzwCoTVmr6tUe7ZCc/zMgKI45FRB7KnXvbNCaJntqwKIPdZyX/nP5qXk4d8uu+agWRC1BoIfkMXvyO2HgwkuPJcCczQYMGit5xmUZaVBBC2dUgoIXQt6ip/VQwh+PRrzB5yN1DvjwH6C3zgIf/2cXOdAwb7sk6z8iYnkeoaaU9WL3RdXE1y6Nf9fg3V2+uMRfb/taZeV23rz0Q+mylfY6mptXj39g34P/gAqxdvi5O+DhwAAAABJRU5ErkJggg==",
  test:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEV7W/sAAAD6+f6EZP53afx8W/t7W/v/AP+aWP6vnP0AAP9/P//Lvf5/P7+AYP+qqv+YLyrkAAAAEHRSTlP+AP/+DZhiARH/AQT/BFcD9NbB+gAAAvJJREFUeNqFlk1IFGEYx3/zvqbNquVSmZBhoViRi+OOWh0K+zz1CXaJQGkPHiIUhA7dggg8VEKHLkme7BASEWFQlmVQWNmYfUorHQq2D2EjM6yG6TAzuzO7M/Wcnn3///k/7zzP+39nlShOJPoietEV4OC5p+3NY+6ycJOOvg1NN6Y1kNO7W7vHjrvriqNQMts0rD11FnWzcXCkxUeQMzvuxAz3KWSs5naD/VOqAFwafmWmMjhWqnDr2G/PHiKJzSa+MF7U9mcJau2+JDkx/iPRmynRdmvWyCVYqV3jHx1C4Z+1d8kLq/RVm2GXOPMiSUCMb35r70Et3WIEEcwPE72gRJHKikACcm/aQKp0VgwF4liLkiZKVPKVsNiKIaBBC8PlEpBqJ0NhBKskaSrLG24SHqdmqFqmhePywDd5dP5ROMF6F5MF1c8CkE1L7eE3DgjZH4Crn+bt5JcmjFgAoYf5XgAmTVm8KJUv8BIepgFEvVgfILAum14X5A9KpoEue6KI6nyBeqDIJhAX6WCBDrcTIqA7QKQrQ5+ycgmrgXlXuFzJKjvOKCkHpskzr1rlbPc0kH0sS+jBrqX2AqWeLbvJW1icBs4+AuV1PkGWQfFnkG8Ab/fdEiYwN2I3SfE2V7gSZcARTaaBYx5cE/udbAIgbXm6DMCCzFuYZYBYBVzwtU2U4ZUAIi1eXBFJnwQw67e4QMuReO+bLOIlfgnFP7k9wjPMCfxdBkgLbdInofhPYEwKs90nkSNQaHDC+1byfM7hKbj8f/MujD/4h3kPDxE9mQgnNFdEpfo4EmA+p8LG4lQBPAu9xMwZkKrVGXhDADQnP/7/IhVQeLE6WCA+1g4Cfn6/H9gKWVnfZR/a7rpAifjoGudU/9KDJGSl3u8e+4E6PY8h9dFDGV/8nLqWVyRe3NeVNc5c36j041rdVLvXWYkv26SnitRqrtb6rGdWPtk+qbu4Hmscvmf4vTnb8XjnSqlrIHXteevg8Zacj3vo34O/tLPXLHpdJI4AAAAASUVORK5CYII=",
  info:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEVrcoAAAAD3+PhmbXtydntrc4FkZpJqcH61ucCeo6xqcH5tdIIAAP////9Vqqo/P39rWUIuAAAAEHRSTlP+AP/9CpIXpv//X2IBAQME2ePPcwAAAmdJREFUeNrVVktrU0EU/u6cpDE3lXawdVVKTVcq0Qmx4CLSBlMXohihIOgiKcVdlWz8BS7dBKSLuMpS8UHcdOXC0m5EpKMigqBEfCDS1vigEmWMi5uaOXncZOu3uffc883Mecw55zoSDaweo3MbtwBcSV3TybWdz84OwdCUW268B7N31+MthLpzfglQGgAZYPlCddhTCO9BK0eWCNAAYAB18viYYjtUDnwAx/3L36wdaHIKylYT5qLehwAAIJZdUNomGDr4yPVepZRybZSv9/Y4e0pKKSkMRL6ORtZbCfXE6ta9m56R5GwZtEPtq2qPoIbK6ITgkAEoDNrU9Y6EQ2fwCY5EZjqHznAHf8ORJD43XSQF0xTMfEULiDg1QxDLbj9vBkPtmQDk25LlvIhGJ6yQuONSRC7aFhSAsCVunyiLH0/BCTVb3j0jVvYTukJdHxP5nB3FPBCyRD3wE2mWp6PR6FWWsTRGeA6LRZ7XVMBhsrkBdi8wjBkfGwEVEDB+BA20ZDqR4HIEGWZUAmAMCiLPFrTkAgiJAltQ+FdKDdS4iGqbmQI98H8Q8v76kKgoPz39ETntRzADPNTtqAn4XxiIF/4X5rSo+x9RFQo+bhBImJKPG8bVolDyK71fYTH90rAy4DZeei8GD6N7beL7Q95AoIpF+0R3XDoyGH/QPIT1KKj0ZhlyZG83RwnzKdlHGwTRRudwq5TWvVtxz2YeALBr9su7J236xLOPtzN9DBRvqKnsQoznjGKvXNOceoRkmQ0tMsGk1628ujCvH/PmZXDnjbYLZ3J51r6cCnOL0T5Hc9/DvevvwV/BZrVMlO/WMgAAAABJRU5ErkJggg==",
};

/** @type {Map<string, any>} */
const iconCache = new Map();

/** @param {string} pathname @returns {Response|null} */
export function serveIcon(pathname) {
  const match = /^\/icon\/([a-z]+)\.png$/.exec(pathname);
  if (!match) return null;
  const name = match[1];
  if (!ICONS_B64[name]) return new Response("not found", { status: 404 });
  let bytes = iconCache.get(name);
  if (!bytes) {
    bytes = b64ToBytes(ICONS_B64[name]);
    iconCache.set(name, bytes);
  }
  return new Response(bytes, {
    headers: { "content-type": "image/png", "cache-control": "public, max-age=86400" },
  });
}

// --------------------------- ACTION BUTTONS ----------------------------------

/** @param {string} type @param {any} d @returns {string[]} */
export function actionNamesFor(type, d) {
  switch (type) {
    case "sandbox.created":   return ["note"];
    case "sandbox.started":   return ["stop", "pause", "ssh", "note"];
    case "sandbox.stopped":   return ["start", "note"];
    case "sandbox.suspended": return [d.reason === "user" ? "resume" : "wake", "note"];
    case "sandbox.error":     return ["start", "stop", "note"];
    case "sandbox.deleted":   return ["note"];
    default:                  return [];
  }
}

/**
 * Returns an `actions` block, or null when buttons must not be shown.
 * @param {Env} env @param {AccountsData} accounts @param {unknown} orgId @param {unknown} sandboxId
 * @param {unknown} sandboxName @param {string} account @param {string[]} names
 */
export function buildActionsBlock(env, accounts, orgId, sandboxId, sandboxName, account, names) {
  if (names.length === 0) return null;
  if (typeof orgId !== "string" || typeof sandboxId !== "string") return null;
  if (!ORG_ID.test(orgId) || !MACHINE_ID.test(sandboxId)) return null;
  if (!env.SLACK_SIGNING_SECRET) return null;
  if (!accounts.keys[orgId]) return null;

  const label = String(sandboxName ?? sandboxId);
  const elements = names.map((name) => {
    const action = CARD_ACTIONS[name];
    /** @type {any} */
    const button = {
      type: "button",
      action_id: `ib_${name}`,
      text: { type: "plain_text", text: action.label },
      value: JSON.stringify({ o: orgId, m: sandboxId, a: name, n: label }),
    };
    if (action.style) button.style = action.style;
    if (action.confirm) {
      button.confirm = {
        title: { type: "plain_text", text: cut(`${action.label} ${label}?`, 100) },
        text: { type: "mrkdwn", text: cut(`${action.label} sandbox *${esc(label)}* on *${esc(account)}*?\n${action.confirm}`, 300) },
        confirm: { type: "plain_text", text: action.label },
        deny: { type: "plain_text", text: "Cancel" },
      };
    }
    return button;
  });
  return { type: "actions", block_id: "ib_actions", elements };
}

// --------------------------- INTERACTION & REPLY HELPERS ---------------------

/** @param {number} seconds */
const ttlText = (seconds) => (seconds >= 86400 ? `${seconds / 86400} day` : seconds >= 3600 ? `${seconds / 3600} h` : `${Math.round(seconds / 60)} min`);

const TEXT_RULE = "─".repeat(24);

/**
 * Puts a divider between the items of a card. A container holds at most 10 child blocks,
 * so with many items the divider becomes a text line at the top of each item instead.
 * @param {any[]} items @returns {any[]}
 */
export function separate(items) {
  if (items.length < 2) return items;
  if (items.length * 2 - 1 <= MAX_CARD_CHILDREN) return items.flatMap((b, i) => (i === 0 ? [b] : [{ type: "divider" }, b]));
  return items.map((b, i) => (i > 0 && b.type === "section" && b.text ? { ...b, text: { ...b.text, text: cut(`${TEXT_RULE}\n${b.text.text}`, MAX_TEXT) } } : b));
}

/** one machine's SSH command: name and command full width, details in two columns
 * @param {string} label @param {string} name @param {string} command @param {string|undefined} expiresAt @param {string|undefined} state */
export function sshItem(label, name, command, expiresAt, state) {
  /** @type {any[]} */
  const fields = [
    field("How to use", "Use this command to connect to the machine"),
  ];

  if (expiresAt) fields.push(field("Valid until", whenText(expiresAt)));
  if (state) {
    fields.push(field("Machine", state === "running" ? "running" : `${esc(state)}: start it first`));
  }

  return {
    type: "section",
    text: {
      type: "mrkdwn",
      text: cut(
        `*${esc(label)}*  ·  \`${safeCode(name)}\`\n\`\`\`${safeCode(command)}\`\`\``,
        MAX_TEXT,
      ),
    },
    fields: fields.slice(0, 10).map((f) => ({
      ...f,
      text: cut(f.text, 2000),
    })),
  };
}

/** @param {string} text */
export const noteBlock = (text) => ({ type: "section", text: { type: "mrkdwn", text: cut(text, MAX_TEXT) } });

/** a result card (same container look as the alert cards)
 * @param {string} title @param {string} subtitle @param {string} icon @param {any[]} body @param {string} footerText
 * @param {string} [fallback] notification text @returns {View} */
export function resultView(title, subtitle, icon, body, footerText, fallback) {
  const items = separate(body);
  const shown = items.length > MAX_CARD_CHILDREN ? [...items.slice(0, MAX_CARD_CHILDREN - 1), noteBlock(`_…and ${items.length - MAX_CARD_CHILDREN + 1} more_`)] : items;
  return {
    title: cut(title, MAX_TITLE),
    subtitle: cut(subtitle, MAX_TITLE),
    icon,
    collapsed: true,
    body: shown,
    footer: { type: "context", elements: [{ type: "mrkdwn", text: footerText }] },
    fallback: fallback ?? `${title}: ${subtitle}`,
  };
}

/** Splits long block lists into multiple result Views (<= 10 child blocks each).
 * @param {string} title @param {string} subtitle @param {string} icon @param {any[]} body @param {string} footerText
 * @param {string} [fallback] @returns {View[]} */
export function resultViews(title, subtitle, icon, body, footerText, fallback) {
  const items = Array.isArray(body) ? body : [];
  if (separate(items).length <= MAX_CARD_CHILDREN) {
    return [resultView(title, subtitle, icon, items, footerText, fallback)];
  }
  const chunkSize = 5;
  /** @type {any[][]} */
  const chunks = [];
  for (let i = 0; i < items.length; i += chunkSize) {
    chunks.push(items.slice(i, i + chunkSize));
  }
  return chunks.map((chunk, idx) => {
    const pageSub = chunks.length > 1 ? `${subtitle} (${idx + 1}/${chunks.length})` : subtitle;
    return resultView(title, pageSub, icon, chunk, footerText, idx === 0 ? fallback : `${title} (${idx + 1}/${chunks.length})`);
  });
}

/** Builds an error container View.
 * @param {string} message @param {string} [title] @param {string} [subtitle] @returns {View} */
export function errorView(message, title = "Error", subtitle = "InstaBox") {
  return {
    ...resultView(title, subtitle, "error", [noteBlock(esc(message))], "only visible to you", message),
    isError: true,
    defaultCollapsed: false,
  };
}

/** Slack only accepts replies to response_url on its own host.
 * @param {unknown} url */
export const isSlackResponseUrl = (url) => typeof url === "string" && url.startsWith("https://hooks.slack.com/");

/** @param {unknown} url @param {Record<string, unknown>} message */
export async function postToResponseUrl(url, message) {
  if (!isSlackResponseUrl(url)) {
    safeLog("no usable response_url");
    return { ok: false, status: 0 };
  }
  try {
    const res = await fetch(String(url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(message) });
    return { ok: res.ok, status: res.status };
  } catch (err) {
    safeLog("response_url failed:", String(err));
    return { ok: false, status: 0 };
  }
}

/** @param {string} url @param {any} payload */
export async function postToSlack(url, payload) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
  return { ok: res.ok, status: res.status, text: res.ok ? "" : await res.text() };
}

/** a container card as a reply; classic blocks if Slack refuses the container
 * @param {unknown} url @param {"ephemeral"|"in_channel"} visibility @param {View} view @param {string} base */
export async function replyCard(url, visibility, view, base) {
  const head = { response_type: visibility, replace_original: false };
  const sent = await postToResponseUrl(url, { ...head, ...renderContainer(view, `${base}/icon/${view.icon}.png`) });
  if (sent.ok || sent.status !== 400) return;
  safeLog("container rejected by response_url, using classic layout");
  await postToResponseUrl(url, { ...head, ...renderClassic(view) });
}

/** Sends one or more container cards via response_url in a single message (with classic fallback).
 * @param {unknown} url @param {"ephemeral"|"in_channel"} visibility @param {View | View[]} viewOrViews @param {string} base */
export async function replyCards(url, visibility, viewOrViews, base) {
  const views = Array.isArray(viewOrViews) ? viewOrViews : [viewOrViews];
  if (views.length === 0) return;
  const head = { response_type: visibility, replace_original: false };
  const sent = await postToResponseUrl(url, { ...head, ...renderContainers(views, base) });
  if (sent.ok || sent.status !== 400) return;
  safeLog("container rejected by response_url, using classic layout");
  await postToResponseUrl(url, { ...head, ...renderClassics(views) });
}

/** Posts one or more container cards to a Slack webhook URL in a single message (with classic fallback).
 * @param {string} url @param {View | View[]} viewOrViews @param {string} base */
export async function postContainersToSlack(url, viewOrViews, base) {
  const views = Array.isArray(viewOrViews) ? viewOrViews : [viewOrViews];
  if (views.length === 0) return { ok: true, status: 200, text: "" };
  const sent = await postToSlack(url, renderContainers(views, base));
  if (sent.ok || sent.status !== 400) return sent;
  safeLog("slack rejected container block, using classic layout:", sent.text);
  return postToSlack(url, renderClassics(views));
}

/** @param {unknown} url @param {"ephemeral"|"in_channel"} visibility @param {string} text @param {string} [base] */
export const replyToSlack = (url, visibility, text, base = "") =>
  replyCard(url, visibility, errorView(text), base);

/** the SSH command (secret): ONE private card, shown only to the person who asked
 * @param {string} base @param {{ responseUrl: unknown, ttl: number, labels: string[], body: any[] }} p */
export async function deliverSsh(base, p) {
  const when = ttlText(p.ttl);
  const text = `${p.labels.map(esc).join(", ")}: ${when} SSH token`;
  await replyCard(p.responseUrl, "ephemeral", resultView(`SSH token · ${when}`, p.labels.join(", "), "info", p.body, "only visible to you  ·  expires after " + when, text), base);
}

// ------------------------- COMMAND PANELS & STATUS ---------------------------

/** @param {string} id @param {string} label @param {Record<string, any>} [extra] */
export const panelButton = (id, label, extra = {}) => ({
  type: "button",
  action_id: `ib_m_${id}`,
  text: { type: "plain_text", text: label },
  ...extra,
});

/** multi-select picker with up to 100 accounts (keeps block_id/action_id for pickedOrgs)
 * @param {AccountsData} accountsData */
export const accountPicker = (accountsData) => ({
  type: "actions",
  block_id: MENU_BLOCK_ID,
  elements: [
    {
      type: "multi_static_select",
      action_id: PICK_ACTION_ID,
      placeholder: { type: "plain_text", text: "Select accounts" },
      options: menuAccounts(accountsData)
        .slice(0, 100)
        .map((a) => ({ text: { type: "plain_text", text: a.label }, value: a.orgId })),
    },
  ],
});

/** small panels, one per slash command: tick machines, press the button
 * @type {Record<string, { title: string, hint: string, buttons: { id: string, label: string, style?: string, confirm?: object }[], ttl?: boolean }>} */
export const COMMAND_PANELS = {
  "/ssh":     { title: "SSH token", hint: "Pick how long the token lasts and the machines.", ttl: true, buttons: [{ id: "sshgo", label: "Get SSH command", style: "primary" }] },
  "/mstatus": { title: "Machine status", hint: "Pick the machines, or check all of them.", buttons: [{ id: "status", label: "Check" }, { id: "all", label: "Check all" }] },
  "/start":   { title: "Start machines", hint: "Pick the machines to start.", buttons: [{ id: "start", label: "Start", style: "primary" }] },
  "/stop":    { title: "Stop machines", hint: "Pick the machines to stop.", buttons: [{ id: "stop", label: "Stop", style: "danger", confirm: STOP_CONFIRM }] },
  "/resume":  { title: "Resume machines", hint: "Pick the paused machines to resume.", buttons: [{ id: "resume", label: "Resume", style: "primary" }] },
  "/wake":    { title: "Wake machines", hint: "Pick the machines to wake.", buttons: [{ id: "wake", label: "Wake", style: "primary" }] },
};

/** Builds the /menu control panel blocks.
 * @param {AccountsData} accountsData */
export function buildMenuBlocks(accountsData) {
  return [
    { type: "header", text: { type: "plain_text", text: "InstaBox control" } },
    { type: "section", text: { type: "mrkdwn", text: "Tick one or more accounts, then press an action." } },
    accountPicker(accountsData),
    {
      type: "actions",
      block_id: "ib_menu_power",
      elements: [
        panelButton("status", "Status"),
        panelButton("start", "Start", { style: "primary" }),
        panelButton("stop", "Stop", { style: "danger", confirm: STOP_CONFIRM }),
        panelButton("pause", "Pause"),
        panelButton("resume", "Resume"),
        panelButton("wake", "Wake"),
      ],
    },
    {
      type: "actions",
      block_id: "ib_menu_more",
      elements: [
        panelButton("ssh1", "SSH 1h"),
        panelButton("ssh24", "SSH 24h"),
        panelButton("snaps", "Snapshots"),
        panelButton("snap", "Save snapshot"),
        panelButton("all", "Status of all"),
      ],
    },
  ];
}

/** @param {AccountsData} accountsData @param {string} command @returns {any[]|null} */
export function buildCommandPanel(accountsData, command) {
  if (command === "/menu") return buildMenuBlocks(accountsData);
  const panel = COMMAND_PANELS[command];
  if (!panel) return null;
  /** @type {any[]} */
  const blocks = [
    { type: "header", text: { type: "plain_text", text: panel.title } },
    { type: "section", text: { type: "mrkdwn", text: panel.hint } },
  ];
  if (panel.ttl) {
    blocks.push({
      type: "actions",
      block_id: TTL_BLOCK_ID,
      elements: [
        {
          type: "radio_buttons",
          action_id: TTL_ACTION_ID,
          initial_option: { text: { type: "plain_text", text: "1 hour" }, value: "1h" },
          options: [
            { text: { type: "plain_text", text: "1 hour" }, value: "1h" },
            { text: { type: "plain_text", text: "24 hours" }, value: "24h" },
          ],
        },
      ],
    });
  }
  blocks.push(accountPicker(accountsData));
  blocks.push({
    type: "actions",
    block_id: "ib_panel_go",
    elements: panel.buttons.map((b) => panelButton(b.id, b.label, { ...(b.style ? { style: b.style } : {}), ...(b.confirm ? { confirm: b.confirm } : {}) })),
  });
  return blocks;
}

/** Builds a container View for a slash command panel (stays open by default).
 * @param {AccountsData} accountsData @param {string} command @returns {View|null} */
export function buildCommandPanelView(accountsData, command) {
  const blocks = buildCommandPanel(accountsData, command);
  if (!blocks) return null;
  const header = blocks[0]?.type === "header" ? String(blocks[0]?.text?.text ?? "InstaBox control") : "InstaBox control";
  const body = blocks[0]?.type === "header" ? blocks.slice(1) : blocks;
  return {
    title: cut(header, MAX_TITLE),
    subtitle: command === "/menu" ? "Control panel" : command,
    icon: "info",
    collapsed: false,
    isPanel: true,
    body: body.slice(0, MAX_CARD_CHILDREN),
    footer: { type: "context", elements: [{ type: "mrkdwn", text: "only visible to you" }] },
    fallback: header,
  };
}

/** ids ticked in the menu @param {any} payload @returns {string[]} */
export function pickedOrgs(payload) {
  const options = payload?.state?.values?.[MENU_BLOCK_ID]?.[PICK_ACTION_ID]?.selected_options;
  return Array.isArray(options) ? options.map((o) => String(o?.value ?? "")) : [];
}

/** One account's machine as ONE Slack section.
 * @param {string} account @param {any} m  machine object from the API */
export function statusBlocks(account, m) {
  const state = String(m.state ?? "unknown");
  const desired = m.desiredState && m.desiredState !== m.state
    ? ` → ${esc(m.desiredState)}`
    : "";

  const startedMs = m.runStartedAt ? Date.parse(m.runStartedAt) : NaN;
  const running = state === "running" && !Number.isNaN(startedMs)
    ? Math.max(0, Math.floor((Date.now() - startedMs) / 6e4))
    : null;

  let maxRunLeft = "-";
  if (typeof m.maxRunMinutes === "number" && m.maxRunMinutes > 0) {
    maxRunLeft = running === null
      ? `limit ${durationText(m.maxRunMinutes)}`
      : durationText(Math.max(0, m.maxRunMinutes - running));
  } else if (m.maxRunMinutes === -1) {
    maxRunLeft = "unlimited";
  }

  const autoPause = typeof m.autoSuspendAfterSeconds === "number"
    ? `${Math.round(m.autoSuspendAfterSeconds / 60)} min idle`
    : "off";

  const purpose = String(m.purpose ?? "").trim();
  const project = String(m.project ?? "").trim();

  /** @type {any[]} */
  const fields = [
    field("Project", project ? cut(esc(project), 1900) : "-"),
    field("Purpose", purpose ? cut(esc(purpose), 1900) : "_No purpose set - use /note_"),
    field("State", `*${esc(state)}*${desired}`),
    field("Running for", running === null ? "-" : durationText(running)),
    field("Max-run left", maxRunLeft),
    field("Auto-pause", autoPause),
  ];

  const cooldownMs = m.cooldownUntil ? Date.parse(m.cooldownUntil) : NaN;
  if (!Number.isNaN(cooldownMs) && cooldownMs > Date.now()) {
    fields.push(field("Cooldown until", whenText(m.cooldownUntil)));
  }

  if (m.lastError) {
    fields.push(field("Last error", `\`${cut(safeCode(asText(m.lastError)), 150)}\``));
  }

  return [{
    type: "section",
    text: {
      type: "mrkdwn",
      text: cut(`*${esc(account)}*  ·  \`${safeCode(m.name ?? m.id)}\``, MAX_TEXT),
    },
    fields: fields.slice(0, 10).map((f) => ({
      ...f,
      text: cut(f.text, 2000),
    })),
  }];
}

// ------------------------- SLACK WEB API (MODALS) ----------------------------

/**
 * Calls a Slack Web API JSON endpoint with SLACK_BOT_TOKEN.
 * @param {Env} env @param {string} method @param {Record<string, unknown>} body
 * @returns {Promise<{ ok: boolean, error?: string }>}
 */
export async function callSlackApi(env, method, body) {
  const token = String(env.SLACK_BOT_TOKEN ?? "").trim();
  if (!token) return { ok: false, error: "missing_slack_bot_token" };
  try {
    const res = await fetch(`https://slack.com/api/${method}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(body),
    });
    /** @type {any} */
    let data = null;
    try {
      data = await res.json();
    } catch {
      // non-JSON
    }
    if (!res.ok || !data?.ok) {
      return { ok: false, error: String(data?.error ?? `http_${res.status}`) };
    }
    return { ok: true };
  } catch (err) {
    return { ok: false, error: String(err) };
  }
}

/**
 * Calls Slack views.open with SLACK_BOT_TOKEN.
 * @param {Env} env @param {unknown} triggerId @param {any} view
 * @returns {Promise<{ ok: boolean, error?: string }>}
 */
export async function openSlackModal(env, triggerId, view) {
  const tid = String(triggerId ?? "").trim();
  if (!tid) return { ok: false, error: "missing_trigger_id" };
  return callSlackApi(env, "views.open", { trigger_id: tid, view });
}

/**
 * Calls Slack views.update with SLACK_BOT_TOKEN.
 * @param {Env} env @param {unknown} viewId @param {any} view
 * @returns {Promise<{ ok: boolean, error?: string }>}
 */
export async function updateSlackModal(env, viewId, view) {
  const vid = String(viewId ?? "").trim();
  if (!vid) return { ok: false, error: "missing_view_id" };
  return callSlackApi(env, "views.update", { view_id: vid, view });
}
