
import json
import os
import argparse
import base64
import re
import jsbeautifier
from urllib.parse import urlparse, unquote


"""
`parser.py` is a HAR file processor. It takes as input a `.har` file exported from a browser and produces a structured output directory containing:

* Metadata about the HAR.
* JSON dumps of each HTTP request/response.
* Extracted response bodies (assets).
* WebSocket message logs.
* A request index file for reference.

---

### Detailed Behavior

1. **Initialization and Setup**

   * The script requires one argument: the path to a HAR file.
   * An output directory is created alongside the input HAR, named `<harfilename>_output`.
   * If the output directory already exists, it is deleted and recreated.
   * Three subdirectories are always created:

     * `http_requests/` — request/response JSON files.
     * `assets/` — extracted content from responses.
     * `websocket_dump/` — WebSocket messages.
   * A `metadata.json` file is written at the root, containing HAR-level metadata (`version`, `creator`, `browser`, `pages`, `comment`).

---

2. **HTTP Request Handling (`http_requests/`)**

   * Each entry in `log.entries` is processed.
   * The URL is parsed with `urlparse`.
   * A subdirectory is created under `http_requests/` for the domain, followed by sanitized path segments.

     * Example: for `https://example.com/api/v1/users`, the directory would be:

       ```
       http_requests/example.com/api/v1/
       ```
   * A filename is generated in the form:

     ```
     <domain>_<path>_<method>_<timestamp>.json
     ```

     where the path is sanitized (`/api/v1/users` → `api_v1_users`).
   * The JSON file includes:

     * Full request object.
     * Full response object.
     * Timings.
     * Server IP address.
   * A record is added to the index file containing:

     ```
     <timestamp> <tab> <method> <tab> <full_url> <tab> <filepath>
     ```

---

3. **Asset Extraction (`assets/`)**

   * If a response includes a `content` object with `size > 0`, the script attempts to save the body.
   * **Directory rules:**

     * Root (`/`) or empty path → `assets/<domain>/index/`.
     * Path ending with `/` → folder named after the path under `<domain>/`, containing a file `index`.
     * Path ending with a filename → parent directories are created, and the filename is used.
   * **Key detail:** The last path segment (or `index`) is treated as a **folder name**, not a file. Inside that folder, the actual file is saved with its **timestamp** as the filename, preserving multiple versions.

     * Example:

       ```
       assets/example.com/js/app/
         2025-08-20T10-22-11.js
         2025-08-20T10-23-05.js
       ```
   * **File writing rules:**

     * If `encoding=base64`: decode and write binary.
     * If JavaScript (MIME type contains `javascript`): beautify text content and save, falling back to raw if beautification fails.
     * If plain text (non-JS): write directly.
     * If content text is missing but a size is recorded: create a placeholder file noting the expected size.

---

4. **WebSocket Message Handling (`websocket_dump/`)**

   * If `_webSocketMessages` is present in an entry, the messages are saved as a JSON file under `websocket_dump/`.
   * The filename format is:

     ```
     <scheme>_<domain>_<path>_WEBSOCKET_<timestamp>.json
     ```
   * The JSON file contains the complete sequence of WebSocket messages.
   * A record is also added to the index file:

     ```
     <timestamp> <tab> WEBSOCKET <tab> <full_url> <tab> <filepath>
     ```

---

5. **Index File (`requests_index.txt`)**

   * At the end of processing, all accumulated index records are written into `requests_index.txt` in the output directory.
   * Each record is tab-delimited, listing:

     * Timestamp.
     * Request type (method or `WEBSOCKET`).
     * Full URL.
     * File path to the saved JSON or asset.

"""

def sanitize_filename(name):
    """Sanitizes a string to be used as a safe filename."""
    name = re.sub(r'[<>:"/\\|?*]', '_', name)
    name = name.replace('..', '')
    name = name.replace('/', '_')
    return name if name else '_'

def setup_directories(base_path):
    """Creates the necessary output directories."""
    print(f"Setting up output directory at: {base_path}")
    os.makedirs(os.path.join(base_path, 'assets'), exist_ok=True)
    os.makedirs(os.path.join(base_path, 'http_requests'), exist_ok=True)
    os.makedirs(os.path.join(base_path, 'websocket_dump'), exist_ok=True)
    print("Output directories created successfully.")

def save_metadata(log_data, base_output_dir):
    """Saves metadata from the HAR log to a JSON file."""
    metadata = {
        'version': log_data.get('version'),
        'creator': log_data.get('creator'),
        'browser': log_data.get('browser'),
        'pages': log_data.get('pages'),
        'comment': log_data.get('comment')
    }
    filepath = os.path.join(base_output_dir, 'metadata.json')
    with open(filepath, 'w', encoding='utf-8') as f:
        json.dump(metadata, f, indent=4)
    print("Metadata saved.")

def process_har_log(log_data, base_output_dir):
    """Processes the 'log' object from the HAR file."""
    print(f"Found {len(log_data['entries'])} entries in the HAR log.")
    index_records = []
    for i, entry in enumerate(log_data['entries']):
        try:
            request_data = entry.get('request', {})
            response_data = entry.get('response', {})
            url = request_data.get('url')
            if not url:
                print(f"Skipping entry {i} due to missing URL.")
                continue
            url_parts = urlparse(url)
            http_req_dir = os.path.join(base_output_dir, 'http_requests', sanitize_filename(url_parts.netloc))
            path_parts = url_parts.path.strip('/').split('/')
            filename_base = path_parts[-1] if '.' in path_parts[-1] else 'index'
            dir_structure = path_parts[:-1] if '.' in path_parts[-1] else path_parts
            if dir_structure:
                http_req_dir = os.path.join(http_req_dir, *[sanitize_filename(p) for p in dir_structure])
            os.makedirs(http_req_dir, exist_ok=True)
            status = response_data.get('status', '000')
            status_text = response_data.get('statusText', 'Unknown').replace(' ', '_')
            content_type = response_data.get('content', {}).get('mimeType', 'unknown/unknown')
            # New naming scheme using timestamp and path
            timestamp = entry.get('startedDateTime', f'no_timestamp_{i}')
            safe_timestamp = sanitize_filename(timestamp.replace(':', '-').replace('.', '_'))
            safe_path = sanitize_filename(url_parts.path.strip('/').replace('/', '_'))
            if not safe_path:
                safe_path = 'index'
            safe_domain = sanitize_filename(url_parts.netloc)
            method = request_data.get('method', 'NA')
            enriched_filename = f"{safe_domain}_{safe_path}_{method}_{safe_timestamp}.json"
            filepath = os.path.join(http_req_dir, enriched_filename)

            http_info = {
                'request': request_data,
                'response': response_data,
                'timings': entry.get('timings'),
                'serverIPAddress': entry.get('serverIPAddress')
            }
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(http_info, f, indent=4)
            timestamp = entry.get('startedDateTime', 'N/A')
            identifier = f"{timestamp}_{request_data.get('method')}_{url_parts.path}"
            index_records.append(f"{timestamp}\t{request_data.get('method')}\t{url}\t{filepath}")

            content_data = response_data.get('content', {})
            if content_data.get('size', 0) > 0:
                url_path_str = url_parts.path
                asset_base_dir = os.path.join(base_output_dir, 'assets')
                if not url_path_str or url_path_str == '/':
                    dir_path = os.path.join(asset_base_dir, url_parts.netloc)
                    filename = 'index'
                else:
                    if url_path_str.startswith('/'):
                        url_path_str = url_path_str[1:]
                    if url_path_str.endswith('/'):
                        dir_path = os.path.join(asset_base_dir, url_parts.netloc, url_path_str)
                        filename = 'index'
                    else:
                        dir_path = os.path.join(asset_base_dir, url_parts.netloc, os.path.dirname(url_path_str))
                        filename = os.path.basename(url_path_str)
                if not filename:
                    filename = 'index'
                os.makedirs(dir_path, exist_ok=True)

                asset_dir = os.path.join(dir_path, sanitize_filename(filename))
                os.makedirs(asset_dir, exist_ok=True)
                timestamp = entry.get('startedDateTime', f'no_timestamp_{i}')
                safe_timestamp = sanitize_filename(timestamp.replace(':', '-').replace('.', '_'))
                print(os.path.splitext(filename))
                ext = os.path.splitext(filename)[1] or ''
                asset_filepath = os.path.join(asset_dir, f"{safe_timestamp}{ext}")


                content_text = content_data.get('text')
                if content_text:
                    # Check if the content is JavaScript based on mimeType
                    mime_type = content_data.get('mimeType', '').lower()
                    is_js = any(js_type in mime_type for js_type in ['javascript', 'x-javascript'])

                    content_encoding = content_data.get('encoding')
                    if content_encoding == 'base64':
                        decoded_content_bytes = base64.b64decode(content_text)
                        if is_js:
                            try:
                                # Decode bytes to string for the beautifier, then write as text
                                decoded_str = decoded_content_bytes.decode('utf-8', errors='replace')
                                beautified_content = jsbeautifier.beautify(decoded_str)
                                with open(asset_filepath, 'w', encoding='utf-8', errors='replace') as f:
                                    f.write(beautified_content)
                            except Exception:
                                # If beautifying fails, save the raw binary content
                                with open(asset_filepath, 'wb') as f:
                                    f.write(decoded_content_bytes)
                        else:
                            # Not JS, just write the binary content
                            with open(asset_filepath, 'wb') as f:
                                f.write(decoded_content_bytes)
                    else:
                        # Content is plain text
                        if is_js:
                            try:
                                beautified_content = jsbeautifier.beautify(content_text)
                                with open(asset_filepath, 'w', encoding='utf-8', errors='replace') as f:
                                    f.write(beautified_content)
                            except Exception:
                                # If beautifying fails, save the original text
                                with open(asset_filepath, 'w', encoding='utf-8', errors='replace') as f:
                                    f.write(content_text)
                        else:
                            # Not JS, just write the plain text
                            with open(asset_filepath, 'w', encoding='utf-8', errors='replace') as f:
                                f.write(content_text)
                else:
                    with open(asset_filepath, 'w') as f:
                        f.write(f"<!-- Content not available in HAR, expected size: {content_data.get('size')} bytes -->")
            websocket_messages = entry.get('_webSocketMessages')
            if websocket_messages:
                timestamp = entry.get('startedDateTime', f'no_timestamp_{i}')
                safe_timestamp = sanitize_filename(timestamp.replace(':', '-').replace('.', '_'))
                safe_domain = sanitize_filename(url_parts.netloc)
                safe_path = sanitize_filename(url_parts.path.strip('/').replace('/', '_'))
                if not safe_path:
                    safe_path = 'index'

                # Consistent naming scheme: scheme_domain_path_WEBSOCKET_timestamp.json
                ws_filename = f"{url_parts.scheme}_{safe_domain}_{safe_path}_WEBSOCKET_{safe_timestamp}.json"
                ws_filepath = os.path.join(base_output_dir, 'websocket_dump', ws_filename)

                with open(ws_filepath, 'w', encoding='utf-8') as f:
                    json.dump(websocket_messages, f, indent=4)

                # Add WebSocket entry to index file
                index_records.append(f"{timestamp}\tWEBSOCKET\t{url}\t{ws_filepath}")


        except Exception as e:
            print(f"Skipping entry {i} ({url}) due to error: {e}")
    index_filepath = os.path.join(base_output_dir, 'requests_index.txt')
    with open(index_filepath, 'w', encoding='utf-8') as f:
        f.write('\n'.join(index_records))
    print("Request index file created.")

def main():
    parser = argparse.ArgumentParser(description='Parse a HAR file and extract its contents.')
    parser.add_argument('har_file', help='The path to the HAR file.')
    args = parser.parse_args()
    if not os.path.exists(args.har_file):
        print(f"Error: The file '{args.har_file}' does not exist.")
        return
    har_file_dir = os.path.dirname(os.path.abspath(args.har_file))
    output_dir_name = os.path.splitext(os.path.basename(args.har_file))[0] + '_output'
    base_output_dir = os.path.join(har_file_dir, output_dir_name)
    if os.path.exists(base_output_dir):
        import shutil
        shutil.rmtree(base_output_dir)
    os.makedirs(base_output_dir)
    setup_directories(base_output_dir)
    print(f"Processing HAR file: {args.har_file}")
    try:
        with open(args.har_file, 'r', encoding='utf-8') as f:
            har_data = json.load(f)
    except json.JSONDecodeError:
        print(f"Error: Failed to decode JSON from {args.har_file}. Is it a valid HAR file?")
        return
    except Exception as e:
        print(f"An unexpected error occurred: {e}")
        return
    log = har_data.get('log')
    if not log or 'entries' not in log:
        print("Error: 'log' entry not found or is invalid in the HAR file.")
        return
    save_metadata(log, base_output_dir)
    process_har_log(log, base_output_dir)

if __name__ == '__main__':
    main()
