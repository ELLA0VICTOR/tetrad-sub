# Run Exposure Stage 1

From this directory, build and start the service with Docker.

```sh
docker build -t exposure-stage-1 . && docker run --name exposure-stage-1 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-1
```

The readiness endpoint is `GET /health`. Initialize the fleet through `POST /_test/reset`.
The image needs no network access after build. Its SQLite journal is in
`/data/exposure.sqlite3` inside the container. Use `docker start exposure-stage-1`
to start the same container again and retain its state.
