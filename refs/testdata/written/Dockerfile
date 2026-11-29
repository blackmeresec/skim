FROM python:3.13-slim
# RUN pip install commented-out==1.0.0
RUN pip install --no-cache-dir \
    # a comment inside the instruction
    flask==3.0.0 \

    gunicorn==21.2.0
RUN ["pip", "install", "uvicorn==0.25.0"]
RUN --mount=type=cache,target=/root/.cache pip install pydantic==2.5.3
RUN npm install -g pnpm@8.15.0 && pnpm add express@4.18.2
ADD https://unpkg.com/htmx.org@1.9.10/dist/htmx.min.js /static/
COPY pip install not-a-command==1.0.0 /nowhere
