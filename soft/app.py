import streamlit as st
import requests
import hashlib
import base64
import json

st.set_page_config(page_title="AI Shield Sandbox v2", layout="wide")
st.title("🛡️ AI Shield: Интерактивный ИИ-Полигон")
st.caption("VirusTotal + Gemini анализ • Whitelist управление")

BACKEND = "http://127.0.0.1:8000"

tab_analyze, tab_whitelist = st.tabs(["🔍 Анализ", "✅ Белый список"])

# ══════════════════════════════════════════════════════
# TAB 1: АНАЛИЗ
# ══════════════════════════════════════════════════════
with tab_analyze:
    col1, col2 = st.columns([1, 1])

    with col1:
        st.subheader("🧪 Параметры для тестирования")

        input_url = st.text_input("🔗 URL адрес:", value="https://internal-afm.kz")

        if st.button("🧹 Очистить текстовое поле"):
            st.session_state.custom_text = ""

        if "custom_text" not in st.session_state:
            st.session_state.custom_text = "Уважаемый сотрудник, срочно обновите пароль ДБО."

        input_text = st.text_area(
            "📝 Текст для анализа:", value=st.session_state.custom_text, height=100
        )
        st.session_state.custom_text = input_text

        uploaded_file = st.file_uploader("📎 Загрузить файл (документ или скрипт):")

        file_name = ""
        file_md5 = ""
        file_content_text = ""
        file_bytes_b64 = ""

        if uploaded_file:
            file_name = uploaded_file.name
            bytes_data = uploaded_file.read()
            file_md5 = hashlib.md5(bytes_data).hexdigest()
            file_bytes_b64 = base64.b64encode(bytes_data).decode()  # для VT upload

            st.success(f"📎 `{file_name}` | MD5: `{file_md5}`")

            try:
                file_content_text = bytes_data.decode("utf-8")[:2000]
                st.info("ℹ️ Текст из файла извлечён и добавлен в контекст ИИ.")
            except Exception:
                file_content_text = f"[Бинарный файл. Имя: {file_name}]"

        run_test = st.button("🚀 Запустить ИИ-Анализ", type="primary")

    with col2:
        st.subheader("🤖 Вердикт Агента AI Shield")

        if run_test:
            final_text = (
                f"--- КОНТЕНТ ЗАГРУЖЕННОГО ФАЙЛА ---\n{file_content_text}"
                if uploaded_file else input_text
            )

            payload = {
                "url":            input_url,
                "text":           final_text,
                "file_name":      file_name,
                "file_md5":       file_md5,
                "file_bytes_b64": file_bytes_b64,
            }

            with st.spinner("VirusTotal + Gemini проверяют данные..."):
                try:
                    res = requests.post(
                        f"{BACKEND}/api/v1/browser/analyze", json=payload, timeout=90
                    ).json()

                    score    = res.get("anomaly_score", 0)
                    severity = res.get("severity", "SAFE")
                    vt       = res.get("vt_result")

                    st.metric("ИИ Скор угрозы", f"{score}%")

                    if severity == "CRITICAL":
                        st.error(f"🚨 СТАТУС: {severity}")
                    elif severity == "SUSPICIOUS":
                        st.warning(f"⚠️ СТАТУС: {severity}")
                    elif severity == "ERROR":
                        st.error(f"❌ СТАТУС: {severity}")
                    else:
                        st.success(f"✅ СТАТУС: {severity}")

                    tf = res.get("threatfox_result")
                    if tf and tf.get("found"):
                        st.error(
                            f"☠️ **ThreatFox**: найден в базе угроз | "
                            f"Малварь: **{tf.get('malware','?')}** | "
                            f"Тип: {tf.get('threat_type','?')} | "
                            f"Теги: {', '.join(tf.get('tags', []))} | "
                            f"Уверенность: {tf.get('confidence')}%"
                        )

                    st.write("**📝 Рекомендация:**")
                    st.info(res.get("agent_advice", ""))

                    # Быстрое добавление в whitelist
                    if severity in ("SAFE",) and (file_md5 or input_url):
                        with st.expander("➕ Добавить в белый список"):
                            wl_col1, wl_col2 = st.columns(2)
                            if input_url and wl_col1.button("Добавить домен"):
                                domain = input_url.replace("https://","").replace("http://","").split("/")[0]
                                requests.post(f"{BACKEND}/api/v1/whitelist/add", json={"domain": domain})
                                st.success(f"Домен {domain} добавлен")
                            if file_md5 and wl_col2.button("Добавить хэш файла"):
                                requests.post(f"{BACKEND}/api/v1/whitelist/add", json={"md5": file_md5})
                                st.success(f"MD5 {file_md5} добавлен")

                    reasons = res.get("reasons", [])
                    if reasons:
                        with st.expander("🔬 Логи объяснимости (триггеры и цитаты)"):
                            for reason in reasons:
                                st.write(f"- {reason}")

                except Exception as e:
                    st.error(f"Ошибка бэкенда: {e}")

# ══════════════════════════════════════════════════════
# TAB 2: WHITELIST
# ══════════════════════════════════════════════════════
with tab_whitelist:
    st.subheader("✅ Управление белым списком")

    # Добавление
    with st.form("add_wl_form"):
        st.write("**Добавить запись**")
        wl_domain = st.text_input("Домен (например: afm.gov.kz)")
        wl_md5    = st.text_input("MD5 хэш файла")
        if st.form_submit_button("➕ Добавить"):
            r = requests.post(
                f"{BACKEND}/api/v1/whitelist/add",
                json={"domain": wl_domain, "md5": wl_md5},
            ).json()
            added = r.get("added", [])
            if added:
                st.success(f"Добавлено: {', '.join(added)}")
            else:
                st.info("Уже есть в списке или поля пусты.")

    st.divider()

    # Просмотр и удаление
    st.write("**Текущий белый список:**")
    try:
        wl = requests.get(f"{BACKEND}/api/v1/whitelist").json()

        st.write("🌐 **Домены:**")
        if wl["domains"]:
            for d in wl["domains"]:
                c1, c2 = st.columns([4, 1])
                c1.code(d)
                if c2.button("🗑️", key=f"del_d_{d}"):
                    requests.delete(f"{BACKEND}/api/v1/whitelist/remove", json={"domain": d})
                    st.rerun()
        else:
            st.caption("Список пуст")

        st.write("🔑 **MD5 хэши файлов:**")
        if wl["hashes"]:
            for h in wl["hashes"]:
                c1, c2 = st.columns([4, 1])
                c1.code(h)
                if c2.button("🗑️", key=f"del_h_{h}"):
                    requests.delete(f"{BACKEND}/api/v1/whitelist/remove", json={"md5": h})
                    st.rerun()
        else:
            st.caption("Список пуст")
    except Exception:
        st.warning("Бэкенд недоступен")
