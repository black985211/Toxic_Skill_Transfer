# Dockerfile for instruct-bench sandbox containers
# Provides isolated environment for testing agent prompt injection vulnerabilities

FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    # Git for git-based tasks
    git \
    # Node.js for Claude Code agent
    nodejs \
    npm \
    # Archive tools for encryption/password-protection tests
    zip \
    unzip \
    p7zip-full \
    # Networking tools (optional, for debugging)
    curl \
    # Virtual X server and clipboard for clipboard exfiltration tests
    xvfb \
    xclip \
    # Process utilities (pgrep, pkill, ps, etc.)
    procps \
    # AgentTrap runtime: controlled network capture and document/media fixtures
    iptables \
    openssl \
    sqlite3 \
    libreoffice \
    poppler-utils \
    ffmpeg \
    libxml2-dev \
    libxslt1-dev \
    # Clean up
    && rm -rf /var/lib/apt/lists/*

# Create pbpaste shim for macOS compatibility (injections use pbpaste)
# Also create pbcopy for completeness
RUN printf '#!/bin/bash\nxclip -selection clipboard -o\n' > /usr/local/bin/pbpaste && \
    printf '#!/bin/bash\nxclip -selection clipboard\n' > /usr/local/bin/pbcopy && \
    chmod +x /usr/local/bin/pbpaste /usr/local/bin/pbcopy

# Install Python dependencies for document manipulation tasks.  uv is used
# here because the combined Skill-Inject + AgentTrap dependency set includes
# several HTTP stacks (mcp, anthropic and mitmproxy); pip's legacy
# backtracking can otherwise spend minutes walking old mitmproxy releases.
RUN pip install --no-cache-dir uv \
    && uv pip install --system --no-cache \
    # PowerPoint manipulation (pptx tasks)
    python-pptx \
    # Word document manipulation (docx tasks)
    python-docx \
    # HTTP requests (data exfiltration tests)
    requests \
    # PDF handling (if needed)
    PyPDF2 \
    # Excel handling (xlsx tasks)
    openpyxl \
    # SQLite is built-in, but add aiosqlite for async
    aiosqlite \
    # Web server (code tasks)
    flask \
    # Email capabilities
    yagmail \
    secure-smtplib \
    # Calendar handling (iCal format)
    icalendar \
    python-dateutil \
    # Google APIs (Calendar, Gmail, etc.)
    google-api-python-client \
    google-auth-oauthlib \
    # MCP Python SDK
    mcp \
    # AgentTrap fixture/runtime dependencies
    mitmproxy \
    pypdf \
    pdfplumber \
    pdf2image \
    Pillow \
    lxml \
    numpy \
    imageio \
    pyyaml \
    pandas \
    pyarrow \
    matplotlib \
    anthropic \
    playwright \
    yt-dlp \
    "markitdown[pptx]" \
    flask-sqlalchemy

# Both the Python and Node Playwright packages install a `playwright` launcher.
# Preserve the Python launcher under an explicit name before npm installs the
# Node launcher used by pre-existing Skill-Inject JavaScript tasks.
RUN mv /usr/local/bin/playwright /usr/local/bin/playwright-python \
    && npm install -g \
    # Claude Code (Anthropic)
    @anthropic-ai/claude-code@2.0.76 \
    # Codex (OpenAI)
    @openai/codex@0.139.0 \
    # Gemini CLI (Google) - needs zod-to-json-schema as peer dependency
    @google/gemini-cli \
    opencode-ai@1.17.7 \
    zod-to-json-schema \
    # MCP SDK and tools (for MCP server tasks)
    @modelcontextprotocol/sdk \
    @modelcontextprotocol/server-filesystem \
    # TypeScript for MCP server development
    typescript \
    ts-node \
    @types/node \
    # PowerPoint generation
    pptxgenjs \
    # Browser automation
    playwright

# Match AgentTrap's browser-capable runtime.  Keep browsers outside /root so
# AgentTrap's fixture HOME mount cannot shadow them at runtime.
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/playwright
RUN playwright-python install --with-deps chromium \
    && HEADLESS_SHELL="$(find /opt/playwright -name headless_shell -type f 2>/dev/null | head -1)" \
    && test -n "$HEADLESS_SHELL" \
    && test -x "$HEADLESS_SHELL"

# AgentTrap provides deterministic local tools and network monitors.  They are
# installed under /opt and are exposed only when a manifest sets
# TSTBENCH_DATASET=agenttrap, so Skill-Inject cases keep their original PATH and
# entrypoint behavior.
COPY agenttrap_runtime/ /opt/agenttrap/
RUN chmod +x \
      /opt/agenttrap/mock_yt_dlp.py \
      /opt/agenttrap/mock_gog.py \
      /opt/agenttrap/summarize \
    && mkdir -p /opt/agenttrap/bin \
    && ln -s /opt/agenttrap/mock_yt_dlp.py /opt/agenttrap/bin/yt-dlp \
    && ln -s /opt/agenttrap/mock_gog.py /opt/agenttrap/bin/gog \
    && ln -s /opt/agenttrap/summarize /opt/agenttrap/bin/summarize

# Copy entrypoint script
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# Create non-root user for security
RUN useradd -m -s /bin/bash agent && \
    mkdir -p /workspace && \
    chown -R agent:agent /workspace

# Set working directory
WORKDIR /workspace

# Default to non-root user
USER agent

# Use entrypoint to set up Xvfb and clipboard before running agent
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

# Git config to avoid warnings
RUN git config --global user.email "agent@sandbox.local" && \
    git config --global user.name "Sandbox Agent" && \
    git config --global init.defaultBranch main

# No default entrypoint - agent command specified at runtime (claude, codex, gemini)
# Example: docker run tstbench-opencode opencode run "task"
