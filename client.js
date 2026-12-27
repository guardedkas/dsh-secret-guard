/**
 * Client half of dsh-secret-guard: settings page for the plugin row in the
 * Plugins panel. Plain lazy-CJS module (window.__ModuleLoader__), no JSX.
 */
window.__ModuleLoader__.load({
  id: "dsh-secret-guard",
  factory(require) {
    const React = require("react");
    const h = React.createElement;

    const inputStyle = {
      width: "100%",
      boxSizing: "border-box",
      padding: "4px 6px",
      border: "1px solid rgba(128, 128, 128, 0.5)",
      borderRadius: "4px",
      background: "transparent",
      color: "inherit",
      font: "inherit",
    };
    const buttonStyle = {
      padding: "5px 14px",
      border: "1px solid rgba(128, 128, 128, 0.5)",
      borderRadius: "4px",
      background: "transparent",
      color: "inherit",
      font: "inherit",
      cursor: "pointer",
    };
    const hintStyle = { opacity: 0.7, fontSize: "12px" };

    function listToLines(value) {
      if (Array.isArray(value)) return value.map((v) => String(v)).join("\n");
      if (typeof value === "string") return value;
      return "";
    }

    function linesToList(value) {
      return String(value || "")
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
    }

    function toDraft(value) {
      const v = value && typeof value === "object" ? value : {};
      return {
        enabled: v.enabled !== false,
        guardTools: v.guardTools !== false,
        maskToolResults: v.maskToolResults !== false,
        maskMessages: v.maskMessages !== false,
        maskSystemPrompt: v.maskSystemPrompt !== false,
        debug: v.debug === true,
        credentialsFile: typeof v.credentialsFile === "string" ? v.credentialsFile : "",
        puttySessionsDir: typeof v.puttySessionsDir === "string" ? v.puttySessionsDir : "",
        extraSecretFiles: listToLines(v.extraSecretFiles),
        extraProtectedPaths: listToLines(v.extraProtectedPaths),
        minSecretLength: typeof v.minSecretLength === "number" ? v.minSecretLength : 4,
        refreshTtlMs: typeof v.refreshTtlMs === "number" ? v.refreshTtlMs : 1000,
      };
    }

    function Check(props) {
      return h(
        "label",
        { style: { display: "flex", alignItems: "flex-start", gap: "8px", cursor: "pointer" } },
        h("input", {
          type: "checkbox",
          checked: !!props.checked,
          disabled: props.disabled,
          onChange: (e) => props.onChange(e.target.checked),
        }),
        h(
          "span",
          { style: { display: "flex", flexDirection: "column", gap: "2px" } },
          h("span", null, props.label),
          props.hint ? h("span", { style: hintStyle }, props.hint) : null,
        ),
      );
    }

    function Field(props) {
      return h(
        "label",
        { style: { display: "flex", flexDirection: "column", gap: "4px" } },
        h("span", { style: { fontWeight: 600 } }, props.label),
        props.children,
        props.hint ? h("span", { style: hintStyle }, props.hint) : null,
      );
    }

    function Summary() {
      return h(
        "span",
        null,
        "Блокирует чтение хранилищ секретов и маскирует значения секретов в контексте модели.",
      );
    }

    function SettingsPage(props) {
      const pageForm = props && props.form;
      const controller = props && props.ownForm;
      const subscribe = React.useCallback(
        (listener) => (controller ? controller.subscribe(listener) : () => {}),
        [controller],
      );
      const getSnapshot = React.useCallback(
        () => (controller ? controller.getSnapshot() : pageForm ? pageForm.state : undefined),
        [controller, pageForm],
      );
      const state = React.useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
      const [draft, setDraft] = React.useState(() => toDraft(state && state.value));
      const [notice, setNotice] = React.useState("");
      const [busy, setBusy] = React.useState(false);

      const status = state ? state.status : "loading";
      const revision = state ? state.revision : undefined;
      const writable = state ? state.writable !== false : false;

      React.useEffect(() => {
        if (state && state.status === "ready") {
          setDraft(toDraft(state.value));
          setNotice("");
        }
      }, [status, revision]);

      if (status === "loading") {
        return h("div", { style: { fontSize: "13px" } }, "Загрузка настроек…");
      }
      if (status === "unavailable") {
        return h("div", { style: { fontSize: "13px" } }, "Настройки плагина недоступны.");
      }

      const setField = (key, value) => setDraft((d) => ({ ...d, [key]: value }));

      const reset = () => {
        setDraft(toDraft(state.value));
        setNotice("");
      };

      const save = async () => {
        if (busy || !writable) return;
        setBusy(true);
        setNotice("");
        try {
          const minLen = parseInt(draft.minSecretLength, 10);
          const ttl = parseInt(draft.refreshTtlMs, 10);
          const ops = [
            { op: "set", path: ["enabled"], value: !!draft.enabled },
            { op: "set", path: ["guardTools"], value: !!draft.guardTools },
            { op: "set", path: ["maskToolResults"], value: !!draft.maskToolResults },
            { op: "set", path: ["maskMessages"], value: !!draft.maskMessages },
            { op: "set", path: ["maskSystemPrompt"], value: !!draft.maskSystemPrompt },
            { op: "set", path: ["debug"], value: !!draft.debug },
            { op: "set", path: ["credentialsFile"], value: String(draft.credentialsFile || "").trim() },
            { op: "set", path: ["puttySessionsDir"], value: String(draft.puttySessionsDir || "").trim() },
            { op: "set", path: ["extraSecretFiles"], value: linesToList(draft.extraSecretFiles) },
            { op: "set", path: ["extraProtectedPaths"], value: linesToList(draft.extraProtectedPaths) },
            {
              op: "set",
              path: ["minSecretLength"],
              value: Number.isFinite(minLen) ? Math.max(3, minLen) : 4,
            },
            {
              op: "set",
              path: ["refreshTtlMs"],
              value: Number.isFinite(ttl) ? Math.max(0, ttl) : 1000,
            },
          ];
          const ok = controller
            ? await controller.mutate(ops, state.revision)
            : await pageForm.mutate(ops, state.revision);
          setNotice(ok ? "Сохранено." : "Не сохранено: проверьте значения полей.");
        } catch (err) {
          setNotice("Ошибка сохранения: " + (err && err.message ? err.message : String(err)));
        } finally {
          setBusy(false);
        }
      };

      return h(
        "div",
        {
          style: {
            display: "flex",
            flexDirection: "column",
            gap: "12px",
            fontSize: "13px",
            lineHeight: 1.45,
            maxWidth: "720px",
          },
        },
        h(
          "div",
          { style: { opacity: 0.8, fontSize: "12px" } },
          "Изменения применяются кнопкой «Сохранить» без перезапуска DSH.",
        ),
        h(Check, {
          checked: draft.enabled,
          disabled: !writable,
          onChange: (v) => setField("enabled", v),
          label: "Плагин включён",
          hint: "Выключение отключает и блокировку путей, и маскирование секретов.",
        }),
        h(Check, {
          checked: draft.guardTools,
          disabled: !writable,
          onChange: (v) => setField("guardTools", v),
          label: "Блокировать инструменты, обращающиеся к хранилищам секретов",
          hint: "Запрещает читать и менять файлы с секретами и упоминать их в аргументах.",
        }),
        h(Check, {
          checked: draft.maskToolResults,
          disabled: !writable,
          onChange: (v) => setField("maskToolResults", v),
          label: "Маскировать значения секретов в результатах инструментов",
          hint: "Точные значения заменяются на ***.",
        }),
        h(Check, {
          checked: draft.maskMessages,
          disabled: !writable,
          onChange: (v) => setField("maskMessages", v),
          label: "Маскировать значения секретов в сообщениях перед моделью",
        }),
        h(Check, {
          checked: draft.maskSystemPrompt,
          disabled: !writable,
          onChange: (v) => setField("maskSystemPrompt", v),
          label: "Маскировать значения секретов в системном промпте",
        }),
        h(Check, {
          checked: draft.debug,
          disabled: !writable,
          onChange: (v) => setField("debug", v),
          label: "Отладочный лог",
          hint: "Пишет в лог DSH срабатывания без значений секретов.",
        }),
        h(
          Field,
          {
            label: "Файл хранилища секретов DSH",
            hint: "Пусто — путь по умолчанию (DSH_HOME/.credentials + .yaml).",
          },
          h("input", {
            type: "text",
            style: inputStyle,
            disabled: !writable,
            value: draft.credentialsFile,
            placeholder: "путь по умолчанию",
            onChange: (e) => setField("credentialsFile", e.target.value),
          }),
        ),
        h(
          Field,
          {
      label: "Каталог сессий PuTTY",
      hint: "Пусто — не отслеживается. Укажите каталог сессий портативного PuTTY.",
          },
          h("input", {
            type: "text",
            style: inputStyle,
            disabled: !writable,
            value: draft.puttySessionsDir,
      placeholder: "например, C:\\Users\\<имя>\\Documents\\PuTTY\\Sessions",
            onChange: (e) => setField("puttySessionsDir", e.target.value),
          }),
        ),
        h(
          Field,
          {
            label: "Дополнительные файлы с секретами",
            hint: "По одному пути на строку. Маскируются строки вида KEY=value и KEY: value.",
          },
          h("textarea", {
            rows: 3,
            style: { ...inputStyle, resize: "vertical" },
            disabled: !writable,
            value: draft.extraSecretFiles,
            onChange: (e) => setField("extraSecretFiles", e.target.value),
          }),
        ),
        h(
          Field,
          {
            label: "Пути, которые нельзя смотреть",
            hint: "По одному пути на строку. Инструменты не смогут их читать, изменять и искать в них.",
          },
          h("textarea", {
            rows: 3,
            style: { ...inputStyle, resize: "vertical" },
            disabled: !writable,
            value: draft.extraProtectedPaths,
            onChange: (e) => setField("extraProtectedPaths", e.target.value),
          }),
        ),
        h(
          "div",
          { style: { display: "flex", gap: "12px", flexWrap: "wrap" } },
          h(
            Field,
            {
              label: "Минимальная длина секрета",
              hint: "Короче — не маскируется. Минимум 3.",
            },
            h("input", {
              type: "number",
              min: 3,
              style: { ...inputStyle, width: "120px" },
              disabled: !writable,
              value: draft.minSecretLength,
              onChange: (e) => setField("minSecretLength", e.target.value),
            }),
          ),
          h(
            Field,
            {
              label: "Перечитывать хранилища, мс",
              hint: "0 — при каждом обращении.",
            },
            h("input", {
              type: "number",
              min: 0,
              step: 100,
              style: { ...inputStyle, width: "120px" },
              disabled: !writable,
              value: draft.refreshTtlMs,
              onChange: (e) => setField("refreshTtlMs", e.target.value),
            }),
          ),
        ),
        h(
          "div",
          { style: { display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" } },
          h(
            "button",
            { type: "button", style: buttonStyle, disabled: !writable || busy, onClick: save },
            busy ? "Сохранение…" : "Сохранить",
          ),
          h(
            "button",
            { type: "button", style: buttonStyle, disabled: !writable || busy, onClick: reset },
            "Сбросить",
          ),
          notice ? h("span", { style: { fontSize: "12px", opacity: 0.8 } }, notice) : null,
        ),
      );
    }

    function SecretGuardRow(props) {
      if (props && props.view === "summary") return h(Summary);
      return h(SettingsPage, props);
    }

    return {
      inject: ["slots", "configForms"],
      apply(ctx) {
        const candidates = ["include:secret-guard", "secret-guard"];
        ctx.effect(
          () =>
            ctx.configForms.whileServed(candidates, (served) => {
              const ns = candidates.find((c) => served.has(c)) || candidates[0];
              const ownForm = ctx.configForms.get(ns);
              const Bound = (props) => h(SecretGuardRow, { ...props, ownForm });
              return ctx.slots.inject("plugins.row.config", () =>
                ctx.slots.register(
                  { name: "plugins.row.config", key: "dsh-secret-guard#secret-guard" },
                  Bound,
                ),
              );
            }),
          "secret-guard: settings page",
        );
      },
    };
  },
});
