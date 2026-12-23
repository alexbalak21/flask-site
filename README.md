# Modular Flask app host

A small Flask server that serves a portfolio homepage and several independent front-end "mini apps" from their pre-built static files. Each app lives in its own folder and is mounted on its own URL prefix.

## Apps

| URL | Folder | Description |
|---|---|---|
| `/` | `home/` | Portfolio homepage ("Alex B. - Web Developer"), React build |
| `/apps/react` | `react_app/` | Example React app |
| `/apps/passgen` | `password_generator/` | Password generator (vanilla JS + Bootstrap) |
| `/passgen` | `password_generator/` | Short alias of the above |

## Structure

```
.
├── main.py              # Entry point: creates the app, registers mini apps, serves the homepage
├── app_loader.py        # create_app_blueprint(): builds a blueprint for a mini app
├── requirements.txt
├── home/build/
├── react_app/build/
└── password_generator/build/
    ├── index.html
    ├── favicon.svg
    └── assets/
```

Only the built files are in this project, not the front-end sources.

## Setup

```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
flask --app main run --port 5000
```

Then open http://localhost:5000. `main.py` has no `app.run()`, so `python main.py` does not start a server.

### Production

`flask run` is a development server. Use a WSGI server, for example Gunicorn on Linux (not listed in `requirements.txt`):

```bash
pip install gunicorn
gunicorn --workers 2 --bind 127.0.0.1:8000 main:app
```

Put a reverse proxy such as Nginx in front for HTTPS.

## How routing works

`create_app_blueprint(folder_name, url_prefix, name)` serves `<folder_name>/build`:

| Request | Response |
|---|---|
| `<prefix>/assets/<file>` | File from `build/assets` (Flask's static route) |
| Path containing a `.` | File from `build/`, using `.br` or `.gz` if present |
| Any other path | `build/index.html`, so client-side routing works |

The homepage follows the same logic at `/`, and also uses the `.br`/`.gz` files for its assets. Any unknown path without a `.` returns the homepage.

## Adding a mini app

1. Build the front end with its base path set to its URL. With Vite:

   ```js
   // vite.config.js
   export default { base: "/apps/myapp/" }
   ```

2. Copy the output to `myapp/build/` (with `index.html` at its root and files in `assets/`).

3. Register it in `main.py`:

   ```python
   app.register_blueprint(create_app_blueprint("myapp", "/apps/myapp", name="myapp_main"))
   ```

4. Restart the server.

Each `name` must be unique. To add an alias, register the same folder again with another prefix and name. An alias page still loads its assets from the base path set at build time.

## Known limitations

- Precompressed files are sent without checking the browser's `Accept-Encoding` header.
- Mini app files under `assets/` are served uncompressed, because Flask's static route takes priority over the compression logic.
- `react_app/__init__.py` and `password_generator/__init__.py` define blueprints that `main.py` never uses. `app_loader.py` replaces them.
- `Flask-Compress` and `brotli` are listed as dependencies but not used by the code.
- The password generator uses `Math.random()`, which is not cryptographically secure. Use `crypto.getRandomValues()` before relying on its passwords.
- The password generator loads Bootstrap's script from the jsDelivr CDN.
