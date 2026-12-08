"""MiragePot Elite Dashboard - entry point and page routing.

A comprehensive Streamlit dashboard for MiragePot featuring:
- Real-time session streaming
- Advanced filtering and search
- TTP/Attack stage visualization
- Session risk summaries
- Payload/download capture tracking
- Credentials analytics
- SSH fingerprint insights
- GeoIP mapping
- Analytics charts

Author: Evin Brijesh
"""

from __future__ import annotations

import os

import streamlit as st

from .utils import (
    format_duration,
    get_session_risk_level,
    load_session_logs,
)
from .views import (
    render_actors,
    render_analytics_charts,
    render_credentials_analytics,
    render_filters_panel,
    render_geoip_analytics,
    render_live_sessions_panel,
    render_session_inspector,
    render_session_profiles,
    render_session_risk_summary,
    render_ssh_fingerprints,
)


def main() -> None:
    """Main dashboard entry point."""
    st.set_page_config(
        page_title="MiragePot Elite Dashboard",
        page_icon="",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    # ---- Authentication gate ----
    # P4-03: Require MIRAGEPOT_DASHBOARD_PASSWORD to be set.  The dashboard exposes
    # all session logs including attacker IPs, credentials, and commands — it must
    # never be reachable without a password.  Refuse to start if the variable is unset
    # or empty, rather than silently allowing unauthenticated access.
    required_password = os.environ.get("MIRAGEPOT_DASHBOARD_PASSWORD", "")
    if not required_password:
        st.error(
            "**Dashboard authentication is not configured.**\n\n"
            "Set the `MIRAGEPOT_DASHBOARD_PASSWORD` environment variable before starting "
            "the dashboard.  This variable must not be empty — the dashboard contains "
            "sensitive attacker session data and must be protected."
        )
        st.stop()

    if not st.session_state.get("_auth_ok"):
        st.title("MiragePot Dashboard — Login")
        entered = st.text_input("Password", type="password", key="_auth_input")
        if st.button("Login"):
            import hmac as _hmac

            # P4-08: Use constant-time comparison to prevent timing attacks
            if _hmac.compare_digest(entered, required_password):
                st.session_state["_auth_ok"] = True
                st.rerun()
            else:
                st.error("Incorrect password.")
        st.stop()
    # ---- End authentication gate ----

    # Theme-aware visual polish (better contrast in light mode)
    st.markdown(
        """
    <style>
    :root {
        --mp-accent: #0ea5e9;
        --mp-accent-2: #7c3aed;
        --mp-success: #10b981;
        --mp-warning: #f59e0b;
        --mp-danger: #ef4444;
    }

    .stApp {
        background:
            radial-gradient(circle at 10% 8%, rgba(14, 165, 233, 0.16), transparent 34%),
            radial-gradient(circle at 92% 2%, rgba(124, 58, 237, 0.12), transparent 30%),
            radial-gradient(circle at 55% 100%, rgba(16, 185, 129, 0.06), transparent 26%),
            var(--background-color);
        background-color: var(--background-color);
        color: var(--text-color);
    }

    [data-testid="stSidebar"] > div:first-child {
        background:
            linear-gradient(165deg, rgba(14, 165, 233, 0.10) 0%, rgba(124, 58, 237, 0.08) 100%),
            linear-gradient(180deg, rgba(148, 163, 184, 0.16) 0%, rgba(148, 163, 184, 0.08) 100%);
        border-right: 1px solid rgba(127, 127, 127, 0.30);
    }

    [data-testid="block-container"] {
        background: linear-gradient(180deg, rgba(255,255,255,0.28) 0%, rgba(255,255,255,0.08) 100%);
        border: 1px solid rgba(127, 127, 127, 0.20);
        border-radius: 18px;
        padding: 1.25rem 1.5rem 2rem 1.5rem;
        box-shadow: 0 12px 30px rgba(2, 6, 23, 0.10);
        backdrop-filter: blur(4px);
    }

    .main-header {
        font-size: 2.5rem;
        font-weight: bold;
        background: linear-gradient(90deg, var(--mp-accent) 0%, var(--mp-accent-2) 70%);
        -webkit-background-clip: text;
        background-clip: text;
        -webkit-text-fill-color: transparent;
        margin-bottom: 0;
        letter-spacing: 0.2px;
    }

    .sub-header {
        color: var(--text-color);
        opacity: 0.92;
        font-size: 1rem;
        margin-top: 0;
    }

    [data-testid="metric-container"] {
        background: linear-gradient(135deg, rgba(14, 165, 233, 0.14) 0%, rgba(124, 58, 237, 0.10) 100%);
        border: 1px solid rgba(127, 127, 127, 0.22);
        border-radius: 12px;
        padding: 0.7rem 0.9rem;
    }

    [data-testid="metric-container"] [data-testid="stMetricLabel"] {
        font-weight: 600;
    }

    [data-testid="metric-container"] [data-testid="stMetricValue"] {
        font-weight: 700;
        color: var(--text-color);
    }

    .metric-card {
        background: rgba(127, 127, 127, 0.12);
        padding: 20px;
        border-radius: 8px;
        border-left: 4px solid var(--mp-accent);
    }

    [data-testid="stAlert"] {
        border-radius: 10px;
        border: 1px solid rgba(14, 165, 233, 0.32);
        box-shadow: inset 0 0 0 1px rgba(255,255,255,0.08);
    }

    [data-baseweb="radio"] label:hover {
        background: rgba(14, 165, 233, 0.10);
        border-radius: 8px;
        transition: background 0.2s ease;
    }

    [data-testid="stDataFrame"] {
        border-radius: 12px;
        overflow: hidden;
        border: 1px solid rgba(127, 127, 127, 0.25);
    }

    @media (max-width: 900px) {
        [data-testid="block-container"] {
            padding: 1rem;
            border-radius: 12px;
        }
    }
    </style>
    """,
        unsafe_allow_html=True,
    )

    # Header
    st.markdown(
        '<p class="main-header">MiragePot Elite Dashboard</p>', unsafe_allow_html=True
    )
    st.markdown(
        '<p class="sub-header">AI-Driven Adaptive SSH Honeypot - Advanced Threat Analysis</p>',
        unsafe_allow_html=True,
    )

    # Sidebar navigation
    st.sidebar.title("Navigation")

    # Initialize page in session state if needed
    if "page" not in st.session_state:
        st.session_state.page = "Overview"

    # Get page from session state or radio button
    page = st.sidebar.radio(
        "Select Page",
        [
            "Overview",
            "Live Sessions",
            "Session Browser",
            "Session Profiles",
            "Credentials Analytics",
            "SSH Fingerprints",
            "Geographic Analysis",
            "Analytics Charts",
            "Actor Correlation",
        ],
        index=(
            [
                "Overview",
                "Live Sessions",
                "Session Browser",
                "Session Profiles",
                "Credentials Analytics",
                "SSH Fingerprints",
                "Geographic Analysis",
                "Analytics Charts",
                "Actor Correlation",
            ].index(st.session_state.page)
            if hasattr(st.session_state, "page")
            and st.session_state.page
            in [
                "Overview",
                "Live Sessions",
                "Session Browser",
                "Session Profiles",
                "Credentials Analytics",
                "SSH Fingerprints",
                "Geographic Analysis",
                "Analytics Charts",
                "Actor Correlation",
            ]
            else 0
        ),
    )

    # Update session state
    st.session_state.page = page

    # Auto-refresh controls
    st.sidebar.markdown("---")
    st.sidebar.markdown("### Refresh")
    auto_refresh = st.sidebar.checkbox("Auto-refresh", value=False)
    refresh_interval = st.sidebar.selectbox(
        "Interval (seconds)", [5, 10, 30, 60], index=1
    )

    if st.sidebar.button("Refresh Now"):
        st.rerun()

    # Quick Links section
    st.sidebar.markdown("---")
    st.sidebar.markdown("### 🔗 Quick Links")
    st.sidebar.markdown(
        """
        - [📊 Grafana Dashboards](http://localhost:3000) - Metrics visualization
        - [📈 Prometheus UI](http://localhost:9091) - Raw metrics explorer
        - [🔔 Alertmanager](http://localhost:9093) - Alert management
        """,
        unsafe_allow_html=True,
    )

    if auto_refresh:
        # Use st.empty() + a short script to trigger rerun after the interval
        # without blocking the Streamlit UI thread
        import streamlit.components.v1 as components

        components.html(
            f"""<script>
            setTimeout(function() {{
                window.parent.document.querySelector('button[kind="header"]') ||
                window.parent.location.reload();
            }}, {refresh_interval * 1000});
            </script>""",
            height=0,
        )

    # Load data
    sessions = load_session_logs()

    if not sessions:
        st.info("No session logs found yet. Run the honeypot and wait for connections.")
        st.markdown("""
        ### Quick Start
        1. Start Ollama: `ollama serve`
        2. Pull the model: `ollama pull phi3`
        3. Run MiragePot: `python -m miragepot`
        4. Connect: `ssh root@127.0.0.1 -p 2222` (any password works)
        """)
        return

    # Page routing
    if page == "Overview":
        # Statistics
        total_sessions = len(sessions)
        total_commands = sum(len(s.get("commands", [])) for s in sessions)
        unique_ips = len({s.get("attacker_ip", "") for s in sessions})
        high_risk_sessions = sum(
            1 for s in sessions if get_session_risk_level(s) in ("high", "critical")
        )
        total_downloads = sum(len(s.get("download_attempts", [])) for s in sessions)

        stat_cols = st.columns(5)
        stat_cols[0].metric("Total Sessions", total_sessions)
        stat_cols[1].metric("Total Commands", total_commands)
        stat_cols[2].metric("Unique IPs", unique_ips)
        stat_cols[3].metric("High Risk Sessions", high_risk_sessions)
        stat_cols[4].metric("Download Attempts", total_downloads)

        st.divider()

        # Honeytoken Alert Banner
        # Check if any session has accessed honeytokens
        honeytoken_sessions = []
        for sess in sessions:
            honeytokens = sess.get("honeytokens_summary", {})
            if honeytokens and honeytokens.get("unique_tokens_accessed", 0) > 0:
                honeytoken_sessions.append(
                    {
                        "session_id": sess.get("session_id", "unknown"),
                        "ip": sess.get("attacker_ip", "unknown"),
                        "login_time": sess.get("login_time", ""),
                        "tokens_accessed": honeytokens.get("unique_tokens_accessed", 0),
                        "total_accesses": honeytokens.get("total_accesses", 0),
                        "exfil_attempts": honeytokens.get("exfiltration_attempts", 0),
                    }
                )

        if honeytoken_sessions:
            st.error("⚠️ **HONEYTOKEN ALERT: Credentials have been accessed!**")
            st.markdown(f"""
            **{len(honeytoken_sessions)} session(s)** accessed honeytokens (fake credentials).
            This indicates active credential theft attempts. Review these sessions immediately:
            """)

            # Show table of sessions with honeytoken access
            alert_rows = []
            for hs in honeytoken_sessions[:10]:  # Show top 10
                alert_rows.append(
                    {
                        "Session ID": hs["session_id"][:30] + "...",
                        "IP": hs["ip"],
                        "Login Time": hs["login_time"][:19],
                        "Tokens Accessed": hs["tokens_accessed"],
                        "Total Accesses": hs["total_accesses"],
                        "Exfil Attempts": hs["exfil_attempts"],
                    }
                )

            if alert_rows:
                st.dataframe(alert_rows, use_container_width=True)

            st.divider()

        # Live sessions panel
        render_live_sessions_panel(sessions)

        st.divider()

        # Recent sessions table
        st.markdown("### Recent Sessions")

        # Create table with clickable session IDs
        cols = st.columns([3, 2, 3, 2, 2, 2, 2])
        headers = [
            "Session ID",
            "IP",
            "Login Time",
            "Duration",
            "Commands",
            "Risk",
            "Downloads",
        ]
        for col, header in zip(cols, headers):
            col.markdown(f"**{header}**")

        st.divider()

        for idx, sess in enumerate(sessions[:20]):
            cols = st.columns([3, 2, 3, 2, 2, 2, 2])
            session_id = sess.get("session_id", "unknown")
            commands = sess.get("commands", [])
            risk = get_session_risk_level(sess)

            # Make session ID clickable
            with cols[0]:
                if st.button(
                    session_id[:30] + "...",
                    key=f"sess_btn_{idx}",
                    use_container_width=True,
                ):
                    st.session_state.selected_session_id = session_id
                    st.session_state.page = "Session Browser"
                    st.rerun()

            cols[1].write(sess.get("attacker_ip", "unknown"))
            cols[2].write(sess.get("login_time", "")[:19])
            cols[3].write(format_duration(sess.get("duration_seconds")))
            cols[4].write(str(len(commands)))
            cols[5].write(risk.upper())
            cols[6].write(str(len(sess.get("download_attempts", []))))

    elif page == "Live Sessions":
        render_live_sessions_panel(sessions)

        st.divider()

        # Show most active recent sessions
        st.markdown("### Most Active Recent Sessions")
        active_sessions = sorted(
            sessions, key=lambda s: len(s.get("commands", [])), reverse=True
        )[:10]

        for sess in active_sessions:
            with st.expander(
                f"{sess.get('attacker_ip', 'unknown')} - {len(sess.get('commands', []))} commands"
            ):
                render_session_risk_summary(sess)

    elif page == "Session Browser":
        # Filters
        filtered_sessions, filters = render_filters_panel(sessions)

        st.markdown(f"### Sessions ({len(filtered_sessions)} of {len(sessions)})")

        # Session selection
        session_ids = [s.get("session_id", "unknown") for s in filtered_sessions]

        if session_ids:
            # Check if a session was pre-selected from another page
            default_index = 0
            if (
                hasattr(st.session_state, "selected_session_id")
                and st.session_state.selected_session_id
            ):
                if st.session_state.selected_session_id in session_ids:
                    default_index = session_ids.index(
                        st.session_state.selected_session_id
                    )
                # Clear the selection after using it
                st.session_state.selected_session_id = None

            selected_id = st.selectbox(
                "Select a session to inspect", session_ids, index=default_index
            )
            selected = next(
                (s for s in filtered_sessions if s.get("session_id") == selected_id),
                None,
            )

            if selected:
                st.divider()
                render_session_inspector(selected, sessions)
        else:
            st.warning("No sessions match the current filters.")

    elif page == "Credentials Analytics":
        render_credentials_analytics(sessions)

    elif page == "Session Profiles":
        render_session_profiles()

    elif page == "SSH Fingerprints":
        render_ssh_fingerprints(sessions)

    elif page == "Geographic Analysis":
        render_geoip_analytics(sessions)

    elif page == "Analytics Charts":
        render_analytics_charts(sessions)

    elif page == "Actor Correlation":
        render_actors()


if __name__ == "__main__":
    main()
