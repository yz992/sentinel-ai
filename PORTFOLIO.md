# Portfolio — setup, editing and checklist

A static personal portfolio for **Yosef Zayed Al-Ansy**, built with plain HTML,
CSS and JavaScript, local fonts, no framework, no build step and no third-party
services. It includes a matching one-page CV.

## Run the site

From the repository root:

```bash
./start.sh
```

Then open **http://127.0.0.1:4173**.

If you prefer to start the server manually:

```bash
python3 -m http.server 4173 --bind 127.0.0.1
```

Useful routes while the server is running:

| Page | URL |
| --- | --- |
| Portfolio | `http://127.0.0.1:4173/` |
| Sentinel AI case study | `http://127.0.0.1:4173/work/sentinel-ai.html` |
| Sentinel AI local demo | `http://127.0.0.1:4173/sentinel-ai.html` |
| CV hub — all versions | `http://127.0.0.1:4173/public/cvs.html` |
| CV source | `http://127.0.0.1:4173/public/cv.html` |
| General CV download | `http://127.0.0.1:4173/public/cv.pdf` |
| Trading CV download | `http://127.0.0.1:4173/public/cv-citadel.pdf` |
| Quant software CV download | `http://127.0.0.1:4173/public/cv-point72.pdf` |

Stop the server with `Ctrl C`.

## File map

```text
index.html                       Portfolio homepage
work/sentinel-ai.html            Featured project case study
work/_template.html              Copy this to add a new case study
assets/portfolio.css             Portfolio design system
assets/portfolio.js              Navigation, constellation, portrait fallback
assets/portfolio-favicon.svg     Portfolio mark (YA monogram)
public/cvs.html                  Public CV hub — links to every version
public/cv.html                   Editable general CV source
public/cv.pdf                    General CV, print-ready PDF
public/cv-citadel.pdf            Trading / investment targeted CV
public/cv-point72.pdf            Quantitative software targeted CV
public/images/profile-photo.jpg  Add your portrait here
public/README.md                 Notes for public assets
public/images/README.md          Portrait instructions
```

`work/_template.html` intentionally keeps bracketed placeholders. It is a
copyable development template and is not linked from the published site.

The original Sentinel AI app and its documentation remain in `sentinel-ai.html`,
`assets/styles.css`, `assets/platform.css`, `assets/scanner.js`,
`assets/intel.js`, `assets/report.js`, `assets/app.js` and the Sentinel README
below the portfolio note in `README.md`.

## What is already accurate

These details come from the confirmed brief, the supplied CV and the project
files:

- **Name:** Yosef Zayed Al-Ansy
- **Field:** Computer science student
- **University:** BSc (Hons) Computer Science, University of Greenwich, London,
  Sep 2026 – Jun 2029 (expected)
- **GCSEs:** Paddington Academy, London — grades 9 in Mathematics, Further
  Mathematics, Physics, Chemistry and Biology; UKMT two Gold and two Bronze
  awards
- **Location:** London, United Kingdom
- **Email:** yosefzayed578@yahoo.com
- **Phone:** 07733 362663
- **LinkedIn:** https://www.linkedin.com/in/yosef-al-ansy-a34670329
- **GitHub:** https://github.com/yz992
- **Sentinel AI live demo:** https://yz992.github.io/sentinel-ai/sentinel-ai.html
- **Sentinel AI source:** https://github.com/yz992/sentinel-ai
- **Sentinel AI features:** seven workspaces, local-first processing, on-device
  OCR with Tesseract.js, QR decoding with jsQR, print/download reports and a
  24-case detection test centre
- **Sentinel AI test results:** 24 executed, 0 errors, 23 correct, 1 false
  positive, 0 false negatives, precision 93.8%, recall 100%, F1 96.8% — on the
  bundled dataset only
- **Other projects:** Jarvis (Python voice assistant with Ollama, Qwen3 and
  ElevenLabs) and a TradingView Pine Script indicator
- **Experience section (`#experience`):** Newmark UK business rates internship,
  Shopify e-commerce business, independent trading strategy research and Pine
  Script indicator, Whimsi campus ambassador, and hackathons/programmes
  (Imperial AI Society, EY Foundation Tech Futures, PwC)
- **Activities:** Whimsi campus ambassador at the University of Greenwich;
  Imperial AI Society hackathon weekend, November 2026
- **Coursework:** software engineering group project, team of five, work divided
  across tasks, two people assigned to Task 3, brief covering problem and
  stakeholder analysis, software process choice, requirements, LSEP issues, UML
  design and testing

The Sentinel AI metrics are labelled as results on the project’s bundled test
dataset, not real-world accuracy.

## Profile photo

The portrait is in place at:

```text
public/images/profile-photo.jpg
```

- Cropped to a 4:5 portrait at **800 × 1000 px**, 113 KB.
- EXIF metadata, including any location data, is stripped.
- The image alt text is:

```html
alt="Portrait of Yosef Zayed Al-Ansy"
```

To replace it, crop your photo to 4:5, export around 800 × 1000 px, and
overwrite the file. If the new photo has a different framing, adjust
`object-position` on `.portrait img` in `assets/portfolio.css`.

Do not commit a photo you do not have permission to publish.

## CVs

Three one-page, ATS-readable PDFs are published:

```text
public/cv.pdf            General CV (editable source: public/cv.html)
public/cv-citadel.pdf    Trading / investment intern CV
public/cv-point72.pdf    Quantitative software developer intern CV
```

`public/cvs.html` is the public hub. Every link on it uses a full public URL, so
it can be pasted straight into a job application. The direct URLs are:

```text
https://yz992.github.io/sentinel-ai/public/cv.pdf
https://yz992.github.io/sentinel-ai/public/cv-citadel.pdf
https://yz992.github.io/sentinel-ai/public/cv-point72.pdf
```

The two targeted CVs are copied from the supplied one-page PDFs and are not
regenerated from HTML. To update either one, replace the PDF file directly and
keep it one page. The general CV PDF is self-contained: fonts are embedded, the
contact links are clickable, and it opens in Preview, Acrobat, browsers and on
phones. It is A4, one page, and has no company-specific tailoring.

Edit `public/cv.html` and regenerate the general PDF from the repository root:

```bash
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --headless --disable-gpu --no-pdf-header-footer \
  --print-to-pdf="public/cv.pdf" \
  "file://$PWD/public/cv.html"
```

Keep the body font stack on Helvetica or Arial. “Helvetica Neue” causes some PDF
text extractors to break words into separate lines, which hurts ATS parsing.

The header, hero, contact section and case-study header all link to
`public/cvs.html`. Downloads are named descriptively so recruiters save a clear
file name.

## What still needs your input

The site and CV include only details confirmed by the supplied CV or project
files. Still worth checking:

- Confirmation that the Sentinel AI role wording — product design, front-end and
  detection engine — matches what you personally did.
- Whether you want the phone number on the public homepage. It is currently on
  the CV only.
- Whether to add Jarvis and the TradingView indicator as full case studies on
  the portfolio. The CV lists them; the site still features Sentinel AI only.
- Whether the two items trimmed from the supplied CV — the PwC virtual insight
  programme and the TradingView indicator — should be restored. One page has no
  room for both without cutting something else.

## Add a new project

1. Copy `work/_template.html` to `work/your-project.html`.
2. Replace every bracketed placeholder and add a real screenshot or project
   visual. Use descriptive alt text.
3. Open `index.html`, find the `project-index` section and duplicate one
   `<article class="project-row">` block. Update the title, summary, tags, meta,
   number and link.
4. Add the project to the skills evidence links if it proves a skill you want to
   claim.
5. Keep the project pages typographic. Use whitespace and rules rather than
   boxed cards.
6. To give the new row a cursor-following preview, add
   `data-preview="path/to/screenshot.png"` and
   `data-preview-label="Project name · Overview"` to its `.project-link`.
7. Add the project to `public/cv.html` only if it is documented and you can
   describe your contribution accurately.

## Motion

The site has a light motion layer. It is all CSS and vanilla JavaScript, with no
animation library:

- A short hero intro: the eyebrow, title lines, lede, actions and portrait rise
  in with a stagger.
- Section content fades and rises as it scrolls into view.
- The hero has a soft violet spotlight and a few pixels of portrait parallax
  that follow the pointer.
- Primary buttons drift toward the pointer slightly on hover.
- Project rows draw a violet rule and, on a fine pointer, show a small floating
  screenshot preview.
- The case study counts up its outcome figures when they enter view.
- A thin violet-to-amber progress bar tracks scroll position.
- Chrome and Edge cross-fade between the portfolio and case study using the
  View Transitions API, morphing the page title.

Everything is disabled or reduced when `prefers-reduced-motion: reduce` is set.
If JavaScript fails, a small inline fallback reveals all content after 2.5
seconds, and the page is fully readable with JavaScript disabled. Print styles
also reveal everything.

To add motion to a new element, add `data-reveal` to it in the HTML. The shared
script will reveal it when it enters the viewport. To remove the preview from a
project row, delete its `data-preview` attribute.

## Checklist before publishing

- [x] Use the confirmed name, field and introduction.
- [x] Remove fake email, LinkedIn and location details.
- [x] Verify Sentinel AI features and metrics against the project files.
- [x] Label the metrics as bundled-dataset results only.
- [x] Create a matching one-page CV and downloadable PDF.
- [x] Add `public/images/profile-photo.jpg` and update its alt text.
- [x] Add the university, degree title and dates.
- [x] Add the real email address, phone, LinkedIn and location.
- [ ] Confirm the Sentinel AI role and contribution bullets.
- [x] Add the other verified projects, experience, activities and awards.
- [ ] Check the site at 360 px, 768 px and desktop widths.
- [ ] Tab through the site and confirm focus is visible everywhere.
- [ ] Confirm the mobile menu opens and closes correctly.
- [ ] Test with `prefers-reduced-motion: reduce` enabled.
- [ ] Check the browser console for errors.
- [ ] Confirm the CV PDF is still one page after edits.
- [ ] Run the checks below.

## Checks

There is no package manager or build step. The available checks are static:

```bash
# HTML sanity check (tidy is available on macOS)
tidy -qe index.html work/sentinel-ai.html public/cv.html

# Serve and inspect
./start.sh
```

A clean `tidy` run may still report HTML5 elements it does not recognise. Treat
those as warnings, not errors. The important checks are: no unclosed tags, no
broken internal links, no missing images, no console errors, and a readable
layout at mobile and desktop sizes.

The constellation is a small canvas animation. It pauses when the hero is
offscreen, when the tab is hidden, and when reduced motion is requested. It
renders a single static frame in reduced-motion mode.
