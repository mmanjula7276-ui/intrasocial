"""Mobile-friendly, emoji-free CSS styling for the IntraSocial Streamlit UI."""

MOBILE_FRIENDLY_CSS = """
<style>
    :root {
        --bg-surface: #f8fafc;
        --bg-card: #ffffff;
        --border-subtle: #e2e8f0;
        --text-primary: #0f172a;
        --text-muted: #475569;
        --accent-primary: #1e3a8a;
        --accent-soft: #eff6ff;
        --accent-border: #bfdbfe;
        --success-bg: #f0fdf4;
        --success-text: #166534;
    }

    .block-container {
        padding-top: 1.25rem;
        padding-bottom: 3rem;
        max-width: 960px;
    }

    .is-header {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: 10px;
        padding: 1rem 1.25rem;
        margin-bottom: 1rem;
    }

    .is-brand {
        font-size: 1.35rem;
        font-weight: 700;
        color: var(--text-primary);
        letter-spacing: -0.02em;
        margin: 0;
    }

    .is-subtitle {
        font-size: 0.85rem;
        color: var(--text-muted);
        margin-top: 0.2rem;
    }

    .is-card {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: 10px;
        padding: 1rem 1.15rem;
        margin-bottom: 0.85rem;
    }

    .is-card-title {
        font-size: 1.05rem;
        font-weight: 600;
        color: var(--text-primary);
        margin-bottom: 0.35rem;
    }

    .is-meta {
        font-size: 0.8rem;
        color: var(--text-muted);
        margin-bottom: 0.55rem;
    }

    .is-badge {
        display: inline-block;
        font-size: 0.72rem;
        font-weight: 600;
        padding: 0.15rem 0.5rem;
        border-radius: 999px;
        background: var(--accent-soft);
        color: var(--accent-primary);
        border: 1px solid var(--accent-border);
        margin-right: 0.35rem;
        text-transform: uppercase;
        letter-spacing: 0.03em;
    }

    .is-badge-verified {
        background: var(--success-bg);
        color: var(--success-text);
        border: 1px solid #bbf7d0;
    }

    .is-tag {
        display: inline-block;
        font-size: 0.75rem;
        color: var(--text-muted);
        background: #f1f5f9;
        border: 1px solid var(--border-subtle);
        border-radius: 6px;
        padding: 0.1rem 0.45rem;
        margin-right: 0.3rem;
        margin-top: 0.25rem;
    }

    .is-msg-self {
        background: #eff6ff;
        border: 1px solid #bfdbfe;
        border-radius: 10px;
        padding: 0.75rem 0.95rem;
        margin: 0.4rem 0 0.4rem 12%;
    }

    .is-msg-peer {
        background: #ffffff;
        border: 1px solid var(--border-subtle);
        border-radius: 10px;
        padding: 0.75rem 0.95rem;
        margin: 0.4rem 12% 0.4rem 0;
    }

    .is-mono {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.78rem;
        word-break: break-all;
    }

    div.stButton > button {
        min-height: 42px;
        border-radius: 8px;
        font-weight: 500;
    }

    @media (max-width: 768px) {
        .block-container {
            padding-left: 0.75rem;
            padding-right: 0.75rem;
            padding-top: 0.75rem;
        }
        .is-msg-self {
            margin-left: 4%;
        }
        .is-msg-peer {
            margin-right: 4%;
        }
        div.stButton > button {
            width: 100%;
            min-height: 44px;
        }
    }
</style>
"""
