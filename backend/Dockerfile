FROM soc-platform/python:3.13-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap gcc libffi-dev libssl-dev curl iputils-ping \
    libglib2.0-0t64 libpango-1.0-0 libpangocairo-1.0-0 \
    libcairo2 fonts-noto-cjk libpcap0.8 && \
    ln -sf /usr/lib/x86_64-linux-gnu/libgobject-2.0.so.0 /usr/lib/x86_64-linux-gnu/libgobject-2.0-0 && \
    ln -sf /usr/lib/x86_64-linux-gnu/libglib-2.0.so.0 /usr/lib/x86_64-linux-gnu/libglib-2.0-0 && \
    ln -sf /usr/lib/x86_64-linux-gnu/libgio-2.0.so.0 /usr/lib/x86_64-linux-gnu/libgio-2.0-0 && \
    rm -rf /var/lib/apt/lists/*

# Masscan — pre-compiled binary (built from github.com/robertdavidgraham/masscan)
COPY masscan /usr/local/bin/masscan
RUN chmod +x /usr/local/bin/masscan

WORKDIR /app

COPY requirements.txt .
COPY pip-packages/ /opt/pip-packages/

RUN pip install --no-cache-dir \
    --find-links /opt/pip-packages \
    -i https://pypi.tuna.tsinghua.edu.cn/simple \
    --trusted-host pypi.tuna.tsinghua.edu.cn \
    -r requirements.txt

COPY . .

EXPOSE 9090

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "9090"]
