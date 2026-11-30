"""PDF export of the HTML report.

WeasyPrint renders the same HTML the dashboard shows, so the PDF and the on-screen report cannot drift apart.
It is OPTIONAL: it needs system libraries (Pango), so it is not in requirements.txt (see requirements-pdf.txt).
When it is missing, callers get PdfUnavailable and fall back to the print-ready HTML report.
"""

class PdfUnavailable(RuntimeError):
    """PDF rendering is not possible in this environment."""

def _block_fetch(url, *args, **kwargs):
    # The report is self-contained. Refuse every external fetch so a PDF render can never be made to
    # request a network resource (defence in depth on top of the HTML escaping in report.py).
    raise ValueError(f"external resource blocked: {url[:80]}")

def _weasyprint():
    try:
        import weasyprint  # raises ImportError if absent, OSError if Pango is missing
        return weasyprint
    except Exception as e:
        raise PdfUnavailable(f"PDF rendering needs WeasyPrint and Pango ({type(e).__name__}); "
                             "install with: pip install -r requirements-pdf.txt. "
                             "Fallback: open the HTML report with ?print=1 and save as PDF.") from e

def available():
    try: _weasyprint(); return True
    except PdfUnavailable: return False

def render(html_text):
    """Return the PDF bytes for a report HTML string. Raises PdfUnavailable if WeasyPrint is not usable."""
    wp = _weasyprint()
    return wp.HTML(string=html_text, url_fetcher=_block_fetch).write_pdf()
