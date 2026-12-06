// Challenge 28: SHA-1 secret-prefix MAC — the tag follows the message and cannot be made without the key.
import { tr, h, kv, verdict } from "./common.js";

export function render(el, d) {
  const v = d.test_vector;
  const cases = {
    original: tr("Подлинное сообщение с подлинной меткой", "The genuine message with its genuine tag"),
    tampered_message: tr("Сообщение изменено, метка прежняя", "The message is changed, the tag is the old one"),
    tag_without_key: tr("Сообщение изменено, метка посчитана заново без ключа: SHA1(сообщение)", "The message is changed, the tag is recomputed without the key: SHA1(message)"),
  };
  const mono = (s) => h("div", { class: "mono", style: "word-break:break-all" }, s);
  el.append(
    h("p", {}, tr("MAC — это метка, которую может вычислить только тот, кто знает ключ. Здесь метка = SHA1(ключ ‖ сообщение): получатель пересчитывает её сам и сравнивает с присланной.",
      "A MAC is a tag that only someone who knows the key can compute. Here the tag = SHA1(key ‖ message): the receiver recomputes it and compares it with the one that arrived.")),
    h("h3", {}, tr("Сначала проверяем сам SHA-1", "First, check SHA-1 itself")),
    h("p", {}, tr("SHA-1 написан вручную, поэтому сверяем его с известным эталонным значением из стандарта.",
      "SHA-1 is hand-written, so it is compared with a known reference value from the standard.")),
    kv({ [tr("вход", "input")]: `"${v.input}"`, [tr("наш SHA-1", "our SHA-1")]: v.sha1, [tr("эталон", "reference")]: v.expected }),
    verdict(v.sha1 === v.expected, tr("совпадает с эталоном", "matches the reference"), tr("не совпадает с эталоном", "does not match the reference")),
    h("h3", {}, tr("Три проверки MAC", "Three MAC checks")),
    kv({ [tr("длина секретного ключа, байт", "secret key length, bytes")]: d.key_len, [tr("длина метки, байт", "tag length, bytes")]: d.checks[0].tag.length / 2 }),
    h("ul", { class: "cases" }, d.checks.map((c, i) => h("li", { class: "card", style: "font-family:var(--sans);font-size:13px;padding:10px 12px" },
      h("div", { style: "font-weight:600;margin-bottom:6px" }, `${i + 1}. ${cases[c.case] ?? c.case}`),
      h("div", { class: "rows", style: "align-items:baseline" },
        h("div", { class: "lab" }, tr("сообщение", "message")), mono(c.message),
        h("div", { class: "lab" }, tr("метка", "tag")), mono(c.tag)),
      h("div", { style: "margin-top:6px" }, c.case === "original"
        ? verdict(c.valid, tr("получатель принял", "the receiver accepted it"), tr("получатель отклонил — так быть не должно", "the receiver rejected it — this should not happen"))
        : verdict(!c.valid, tr("получатель отклонил, как и должен", "the receiver rejected it, as it should"), tr("получатель принял подделку", "the receiver accepted a forgery")))))),
    h("p", { style: "margin-top:12px" }, tr("Эти три проверки показывают, что простые подделки не проходят. Они не доказывают, что схема надёжна: челлендж 29 подделывает такую метку, не зная ключа.",
      "These three checks show that the simple forgeries fail. They do not prove the scheme is sound: challenge 29 forges such a tag without knowing the key.")),
  );
}
