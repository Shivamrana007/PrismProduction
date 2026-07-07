# Render Prism intro to video

This folder includes a browser-based workflow for turning the prism intro into a downloadable video.

## Quick way
1. Open [export/prism-capture.html](export/prism-capture.html) in a browser.
2. Click Generate Video.
3. The browser records the animation and downloads a WebM file named prism-production-intro.webm.

## Notes
- This uses the browser's MediaRecorder API, so no ffmpeg install is required.
- The export page is self-contained and works best in Chrome/Edge.
- For a polished final deliverable, you can convert the WebM to MP4 later with a desktop tool if needed.
