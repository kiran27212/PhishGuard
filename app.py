
import streamlit as st
import pandas as pd
import plotly.express as px
from datetime import datetime, timedelta

from detector import analyze_url
from history import save_scan, load_history, clear_history


# ==========================================
# 1. PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="PhishGuard | Security Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ==========================================
# 2. THEME CONFIGURATION
# ==========================================

THEMES = {

    "Dark": {
        "background": "#0b1120",
        "sidebar": "#111c30",
        "card": "#162238",
        "text": "#e2e8f0",
        "muted": "#94a3b8",
        "accent": "#38bdf8",
        "border": "#263449",
        "input": "#172338",
        "plot": "#0b1120"
    },

    "Light": {
        "background": "#f5f8fc",
        "sidebar": "#eaf0f8",
        "card": "#ffffff",
        "text": "#0f172a",
        "muted": "#475569",
        "accent": "#075985",
        "border": "#cbd5e1",
        "input": "#ffffff",
        "plot": "#f5f8fc"
    }

}


if "app_theme" not in st.session_state:

    st.session_state.app_theme = "Dark"


# ==========================================
# 3. SIDEBAR
# ==========================================

with st.sidebar:

    st.markdown("## 🛡️ PhishGuard")

    st.caption("URL SECURITY MONITORING")

    st.divider()

    st.markdown("### 🎨 Appearance")

    theme_choice = st.radio(
        "Select theme",
        ["Dark", "Light"],
        index=["Dark", "Light"].index(
            st.session_state.app_theme
        ),
        horizontal=True,
        key="theme_choice"
    )

    if theme_choice != st.session_state.app_theme:

        st.session_state.app_theme = theme_choice

        st.rerun()

    colors = THEMES[st.session_state.app_theme]

    st.divider()

    st.markdown("### Navigation")

    page = st.radio(
        "Select section",
        [
            "Overview",
            "URL Scanner",
            "Scan History",
            "Analytics",
            "About"
        ],
        key="navigation"
    )

    st.divider()

    st.markdown("### System Information")

    st.success("Application Ready")

    st.caption("Detection Engine: Rule-Based")

    st.caption("Version: 2.1")


# ==========================================
# 4. APPLY THEME
# ==========================================

bg = colors["background"]
sidebar_bg = colors["sidebar"]
card_bg = colors["card"]
text_color = colors["text"]
muted = colors["muted"]
accent = colors["accent"]
border = colors["border"]
input_bg = colors["input"]


st.markdown(
    f"""
    <style>

    .stApp,
    [data-testid="stAppViewContainer"] {{
        background-color: {bg};
        color: {text_color};
    }}

    [data-testid="stHeader"] {{
        background-color: {bg};
    }}

    [data-testid="stSidebar"] {{
        background-color: {sidebar_bg} !important;
        border-right: 1px solid {border};
    }}

    /* SIDEBAR TEXT VISIBILITY */

    [data-testid="stSidebar"],
    [data-testid="stSidebar"] p,
    [data-testid="stSidebar"] span,
    [data-testid="stSidebar"] label,
    [data-testid="stSidebar"] div,
    [data-testid="stSidebar"] h1,
    [data-testid="stSidebar"] h2,
    [data-testid="stSidebar"] h3,
    [data-testid="stSidebar"] small {{

        color: {text_color} !important;

    }}

    [data-testid="stSidebar"]
    [data-testid="stMarkdownContainer"] p {{

        color: {text_color} !important;

    }}

    /* NAVIGATION RADIO BUTTONS */

    [data-testid="stSidebar"]
    [role="radiogroup"] label {{

        color: {text_color} !important;

    }}

    [data-testid="stSidebar"]
    [role="radiogroup"] label p {{

        color: {text_color} !important;

    }}

    /* METRIC CARDS */

    [data-testid="stMetric"] {{

        background-color: {card_bg};

        border: 1px solid {border};

        padding: 18px;

        border-radius: 12px;

    }}

    [data-testid="stMetricLabel"] {{

        color: {muted} !important;

    }}

    [data-testid="stMetricValue"] {{

        color: {text_color} !important;

    }}

    /* INPUT FIELDS */

    .stTextInput input,
    .stTextArea textarea {{

        background-color: {input_bg} !important;

        color: {text_color} !important;

        border: 1px solid {border} !important;

    }}

    .stTextInput label,
    .stSelectbox label,
    .stRadio label {{

        color: {text_color} !important;

    }}

    /* BUTTONS */

    .stButton > button,
    .stFormSubmitButton > button {{

        background-color: #0284c7;

        color: #ffffff !important;

        border: none;

        border-radius: 8px;

        font-weight: 600;

    }}

    .stButton > button:hover,
    .stFormSubmitButton > button:hover {{

        background-color: #0369a1;

        color: #ffffff !important;

    }}

    /* HEADINGS */

    .main-title {{

        font-size: 38px;

        font-weight: 800;

        color: {accent};

        margin-bottom: 0;

    }}

    .subtitle {{

        color: {muted};

        font-size: 14px;

    }}

    /* DATAFRAME */

    [data-testid="stDataFrame"] {{

        border: 1px solid {border};

        border-radius: 10px;

    }}

    /* MAIN CONTENT TEXT */

    [data-testid="stMarkdownContainer"] p,
    [data-testid="stMarkdownContainer"] li,
    [data-testid="stMarkdownContainer"] h1,
    [data-testid="stMarkdownContainer"] h2,
    [data-testid="stMarkdownContainer"] h3,
    [data-testid="stMarkdownContainer"] h4 {{

        color: {text_color};

    }}

    </style>
    """,
    unsafe_allow_html=True
)


# ==========================================
# 5. HELPER FUNCTIONS
# ==========================================

def style_chart(fig):

    fig.update_layout(
        paper_bgcolor=bg,
        plot_bgcolor=bg,
        font_color=text_color,
        margin=dict(
            l=20,
            r=20,
            t=50,
            b=20
        )
    )

    return fig


# ==========================================
# DISPLAY DETECTION RESULTS
# ==========================================

def show_detection_result(result):

    score = result["risk_score"]

    risk_level = result["risk_level"]

    st.divider()

    col1, col2 = st.columns(2)

    with col1:

        st.metric(
            "Risk Score",
            f"{score}/100"
        )

        st.progress(score / 100)

    with col2:

        st.markdown("### Risk Classification")

        if risk_level == "High Risk":

            st.error("🔴 HIGH RISK")

        elif risk_level == "Medium Risk":

            st.warning("🟠 MEDIUM RISK")

        else:

            st.success("🟢 LOW RISK")

    st.divider()

    # URL INFORMATION

    st.subheader("🌐 URL Information")

    info1, info2 = st.columns(2)

    with info1:

        st.write(
            "**Analyzed URL:**",
            result["original_url"]
        )

        st.write(
            "**Actual hostname:**",
            result["domain"]
        )

    with info2:

        st.write(
            "**Protocol:**",
            result["protocol"]
        )

        st.write(
            "**Path:**",
            result["path"] or "/"
        )

    st.divider()

    # DETECTION DETAILS

    st.subheader("🚨 Detection Details")

    if risk_level == "High Risk":

        st.error(
            f"### 🔴 HIGH RISK URL DETECTED\n\n"
            f"Risk Score: {score}/100\n\n"
            "Several suspicious characteristics were identified. "
            "Do not treat this URL as trustworthy based on this analysis."
        )

    elif risk_level == "Medium Risk":

        st.warning(
            f"### 🟠 MEDIUM RISK URL\n\n"
            f"Risk Score: {score}/100\n\n"
            "Some suspicious characteristics were identified. "
            "Exercise caution."
        )

    else:

        st.success(
            f"### 🟢 LOW RISK URL\n\n"
            f"Risk Score: {score}/100\n\n"
            "Few suspicious characteristics were identified "
            "by the current rules."
        )

    if result["detection_details"]:

        st.markdown("#### Detected Suspicious Characteristics")

        for index, detection in enumerate(
            result["detection_details"],
            start=1
        ):

            st.markdown(
                f"**{index}. 🚩 {detection['reason']}**  \n"
                f"<small>Risk points added: "
                f"+{detection['points']}</small>",
                unsafe_allow_html=True
            )

    else:

        st.info(
            "No suspicious characteristics detected by "
            "the current rules."
        )

    st.caption(
        "PhishGuard uses heuristic analysis. It does not visit "
        "the website, follow redirects, or verify live reputation. "
        "A low-risk score does not guarantee safety."
    )


# ==========================================
# 6. LOAD HISTORY
# ==========================================

history = load_history()

# Demo records are used only for the Overview and Analytics displays
# when no genuine scans exist. They are never written to scan_history.csv.
demo_data = pd.DataFrame([
    {"days_ago": 0, "url": "https://www.example.com", "domain": "www.example.com", "risk_score": 5, "risk_level": "Low Risk", "reasons": "Demo record"},
    {"days_ago": 0, "url": "http://192.0.2.10/account/login", "domain": "192.0.2.10", "risk_score": 55, "risk_level": "High Risk", "reasons": "Demo record"},
    {"days_ago": 1, "url": "https://portal.example.org", "domain": "portal.example.org", "risk_score": 10, "risk_level": "Low Risk", "reasons": "Demo record"},
    {"days_ago": 1, "url": "http://secure-update.example/login", "domain": "secure-update.example", "risk_score": 35, "risk_level": "Medium Risk", "reasons": "Demo record"},
    {"days_ago": 2, "url": "https://docs.example.net", "domain": "docs.example.net", "risk_score": 0, "risk_level": "Low Risk", "reasons": "Demo record"},
    {"days_ago": 2, "url": "http://192.0.2.25/verify-account", "domain": "192.0.2.25", "risk_score": 60, "risk_level": "High Risk", "reasons": "Demo record"},
    {"days_ago": 3, "url": "https://mail.example.com", "domain": "mail.example.com", "risk_score": 15, "risk_level": "Low Risk", "reasons": "Demo record"},
    {"days_ago": 4, "url": "http://account-check.example/confirm", "domain": "account-check.example", "risk_score": 30, "risk_level": "Medium Risk", "reasons": "Demo record"},
    {"days_ago": 5, "url": "https://shop.example.org", "domain": "shop.example.org", "risk_score": 5, "risk_level": "Low Risk", "reasons": "Demo record"},
    {"days_ago": 6, "url": "http://192.0.2.40/sign-in", "domain": "192.0.2.40", "risk_score": 70, "risk_level": "High Risk", "reasons": "Demo record"},
    {"days_ago": 7, "url": "https://status.example.net", "domain": "status.example.net", "risk_score": 10, "risk_level": "Low Risk", "reasons": "Demo record"},
    {"days_ago": 8, "url": "http://billing-alert.example/payment", "domain": "billing-alert.example", "risk_score": 40, "risk_level": "Medium Risk", "reasons": "Demo record"},
])

if history.empty:
    dashboard_history = demo_data.copy()
    dashboard_history["timestamp"] = dashboard_history["days_ago"].apply(
        lambda days: (datetime.now() - timedelta(days=int(days))).strftime("%Y-%m-%d %H:%M:%S")
    )
    dashboard_history = dashboard_history.drop(columns=["days_ago"])
    using_demo_data = True
else:
    dashboard_history = history.copy()
    using_demo_data = False


total_scans = len(dashboard_history)
high_risk = int((dashboard_history["risk_level"] == "High Risk").sum())
medium_risk = int((dashboard_history["risk_level"] == "Medium Risk").sum())
low_risk = int((dashboard_history["risk_level"] == "Low Risk").sum())


# ==========================================
# 7. OVERVIEW
# ==========================================

if page == "Overview":

    st.markdown(
        '<p class="main-title">Security Overview</p>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<p class="subtitle">'
        'Monitor URL scanning activity and potential security risks.'
        '</p>',
        unsafe_allow_html=True
    )

    if using_demo_data:
        st.info("Demo mode: these are illustrative sample records, not real scans. Scan a URL to replace this view with your own scan statistics.")

    st.divider()

    # SUMMARY CARDS

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Total Scans",
        total_scans
    )

    col2.metric(
        "🔴 High Risk",
        high_risk
    )

    col3.metric(
        "🟠 Medium Risk",
        medium_risk
    )

    col4.metric(
        "🟢 Low Risk",
        low_risk
    )

    st.divider()

    left, right = st.columns(2)

    with left:

        st.subheader("Risk Distribution")

        if dashboard_history.empty:

            st.info(
                "Scan URLs to view risk distribution."
            )

        else:

            risk_data = pd.DataFrame({

                "Risk Level": [
                    "Low Risk",
                    "Medium Risk",
                    "High Risk"
                ],

                "Scans": [
                    low_risk,
                    medium_risk,
                    high_risk
                ]

            })

            fig = px.pie(
                risk_data,
                names="Risk Level",
                values="Scans",
                hole=0.55,
                color="Risk Level",
                color_discrete_map={
                    "Low Risk": "#22c55e",
                    "Medium Risk": "#f59e0b",
                    "High Risk": "#ef4444"
                }
            )

            st.plotly_chart(
                style_chart(fig),
                use_container_width=True
            )

    with right:

        st.subheader("Recent Scan Activity")

        if dashboard_history.empty:

            st.info(
                "No scanning activity yet."
            )

        else:

            recent = dashboard_history.sort_values(
                "timestamp",
                ascending=False
            ).head(5)

            st.dataframe(
                recent[
                    [
                        "timestamp",
                        "domain",
                        "risk_score",
                        "risk_level"
                    ]
                ],
                use_container_width=True,
                hide_index=True
            )

    st.divider()

    st.caption(
        "Statistics show illustrative sample records until genuine scans are available." if using_demo_data else "Risk statistics are based on the scans stored in your history."
    )


# ==========================================
# 8. URL SCANNER
# ==========================================

elif page == "URL Scanner":

    st.markdown("## 🔍 URL Security Scanner")

    st.markdown(
        "Analyze a URL for potentially suspicious characteristics."
    )

    st.divider()

    with st.form("url_scan_form"):

        url = st.text_input(
            "Enter Website URL",
            placeholder="https://example.com/login"
        )

        scan_button = st.form_submit_button(
            "🔎 Analyze URL",
            use_container_width=True
        )

    if scan_button:

        if not url.strip():

            st.warning("Please enter a URL.")

        else:

            try:

                result = analyze_url(url)

                save_scan(result)

                st.success("URL analysis completed!")

                show_detection_result(result)

            except ValueError as error:

                st.error(
                    f"Invalid URL: {error}"
                )

            except Exception as error:

                st.error(
                    f"An unexpected error occurred: {error}"
                )


# ==========================================
# 9. SCAN HISTORY
# ==========================================

elif page == "Scan History":

    st.markdown("## 📋 Scan History")

    history = load_history()

    if history.empty:

        st.info(
            "No scan history available. Scan a URL first."
        )

    else:

        st.metric(
            "Total Recorded Scans",
            len(history)
        )

        search = st.text_input(
            "🔍 Search URL or Domain",
            placeholder="Enter domain name..."
        )

        filtered = history.copy()

        if search:

            filtered = filtered[
                filtered["url"].astype(str).str.contains(
                    search,
                    case=False,
                    na=False
                )
                |
                filtered["domain"].astype(str).str.contains(
                    search,
                    case=False,
                    na=False
                )
            ]

        st.dataframe(
            filtered.sort_values(
                "timestamp",
                ascending=False
            ),
            use_container_width=True,
            hide_index=True
        )

        st.caption(
            f"Showing {len(filtered)} of {len(history)} records."
        )

        st.divider()

        if st.button("🗑️ Clear Scan History"):

            clear_history()

            st.success("Scan history cleared.")

            st.rerun()


# ==========================================
# 10. ANALYTICS
# ==========================================

elif page == "Analytics":

    st.markdown("## 📊 Security Analytics")

    if using_demo_data:
        st.info("Demo mode: charts below use illustrative sample records, not real scans. Your Scan History page remains unchanged.")

    if dashboard_history.empty:

        st.info(
            "Analytics will appear after scanning URLs."
        )

    else:

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Average Risk Score",
            round(
                dashboard_history["risk_score"].mean(),
                2
            )
        )

        col2.metric(
            "Highest Risk Score",
            dashboard_history["risk_score"].max()
        )

        col3.metric(
            "Unique Domains",
            dashboard_history["domain"].nunique()
        )

        st.divider()

        # RISK DISTRIBUTION

        st.subheader("Risk Distribution")

        risk_counts = dashboard_history["risk_level"].value_counts()

        risk_chart = pd.DataFrame({

            "Risk Level": risk_counts.index,

            "Number of Scans": risk_counts.values

        })

        fig1 = px.bar(
            risk_chart,
            x="Risk Level",
            y="Number of Scans",
            color="Risk Level",
            color_discrete_map={
                "Low Risk": "#22c55e",
                "Medium Risk": "#f59e0b",
                "High Risk": "#ef4444"
            }
        )

        st.plotly_chart(
            style_chart(fig1),
            use_container_width=True
        )

        st.divider()

        # DOMAIN RISK SCORES

        st.subheader("Risk Scores by Hostname")

        fig2 = px.bar(
            dashboard_history,
            x="domain",
            y="risk_score",
            color="risk_level",
            color_discrete_map={
                "Low Risk": "#22c55e",
                "Medium Risk": "#f59e0b",
                "High Risk": "#ef4444"
            },
            labels={
                "domain": "Hostname",
                "risk_score": "Risk Score",
                "risk_level": "Risk Classification"
            }
        )

        st.plotly_chart(
            style_chart(fig2),
            use_container_width=True
        )

        st.divider()

        # SCORE TREND

        st.subheader("Scan Risk Score Trend")

        trend = dashboard_history.copy()

        trend["timestamp"] = pd.to_datetime(
            trend["timestamp"],
            errors="coerce"
        )

        trend = trend.dropna(
            subset=["timestamp"]
        ).sort_values("timestamp")

        if not trend.empty:

            fig3 = px.line(
                trend,
                x="timestamp",
                y="risk_score",
                markers=True,
                labels={
                    "timestamp": "Scan Time",
                    "risk_score": "Risk Score"
                }
            )

            st.plotly_chart(
                style_chart(fig3),
                use_container_width=True
            )


# ==========================================
# 11. ABOUT
# ==========================================

elif page == "About":

    st.markdown(
        '<p class="main-title">About PhishGuard</p>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<p class="subtitle">'
        'A Python-based cybersecurity portfolio project.'
        '</p>',
        unsafe_allow_html=True
    )

    st.divider()

    st.subheader("🛡️ Project Overview")

    st.write(
        "PhishGuard analyzes URLs and identifies potentially "
        "suspicious characteristics using an explainable "
        "rule-based detection engine."
    )

    st.subheader("⚙️ Technologies Used")

    st.markdown(
        "- Python\n"
        "- Streamlit\n"
        "- Pandas\n"
        "- Plotly"
    )

    st.subheader("🔍 Detection Techniques")

    st.markdown(
        "- IP address hostname detection\n"
        "- URL length analysis\n"
        "- @ symbol checks in the network location and path\n"
        "- URL shortener identification\n"
        "- Suspicious keyword detection\n"
        "- Excessive hostname hyphen detection\n"
        "- Suspicious extension detection\n"
        "- Punycode detection\n"
        "- Excessive subdomain detection\n"
        "- HTTP protocol warning"
    )

    st.subheader("⚠️ Important Disclaimer")

    st.warning(
        "PhishGuard provides heuristic risk estimates, not confirmed "
        "phishing verdicts. It does not visit websites, check redirects, "
        "or verify live domain reputation. A low-risk score does not "
        "guarantee that a website is safe."
    )

    st.caption("PhishGuard | Version 2.1")
