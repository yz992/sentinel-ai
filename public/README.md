# Public assets

This folder is served publicly. It contains the downloadable CV and the profile
portrait.

## Profile photo

The portrait is at:

```text
public/images/profile-photo.jpg
```

It is a 4:5 crop at 800 × 1000 px, under 300 KB, with EXIF metadata stripped.
To replace it, export another 4:5 image at roughly that size and overwrite the
file. The alt text in `index.html` is:

```html
alt="Portrait of Yosef Zayed Al-Ansy"
```

Use a photo you have the right to publish.

## CVs

Three public PDFs are served from this folder:

```text
cvs.html         Public hub linking to all versions
cv.html          Editable source for the general CV
cv.pdf           General CV, print-ready PDF
cv-citadel.pdf   Trading / investment intern CV
cv-point72.pdf   Quantitative software developer intern CV
```

The hub uses absolute public URLs so its links can be pasted into job
applications. The two targeted CVs are copied from the supplied one-page PDFs;
replace the files directly to update them. The general PDF is generated from
`cv.html`:

```bash
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --headless --disable-gpu --no-pdf-header-footer \
  --print-to-pdf="public/cv.pdf" \
  "file://$PWD/public/cv.html"
```

Keep every CV to one page and use Helvetica or Arial in `cv.html` so ATS text
extraction stays reliable.
