# Images for sharing

Everything in them is real: the dial shows the grade ssl-toolkit gives example.com, and the windows show the app checking it.

| File | Size | Use it for |
|------|------|------------|
| `open-graph.png` | 1200 × 630 | Link previews on most sites and chat apps. The website uses this one |
| `github-social-preview.png` | 1280 × 640 | GitHub: Settings, then Social preview. GitHub's limit is 1 MB |
| `linkedin-post.png` | 1200 × 627 | A LinkedIn post |
| `linkedin-cover.png` | 1584 × 396 | The background of a personal LinkedIn profile |
| `linkedin-page-cover.png` | 1512 × 256 | The cover of a LinkedIn company page |
| `x-post.png` | 1600 × 900 | Posts on X, Bluesky and Mastodon, and slides |
| `profile-header.png` | 1500 × 500 | The header on X, Bluesky and Mastodon |
| `square.png` | 1080 × 1080 | Square posts anywhere |
| `portrait.png` | 1080 × 1350 | Instagram and Facebook feeds |
| `story.png` | 1080 × 1920 | Stories and other full-screen phone posts |
| `avatar.png` | 1024 × 1024 | Profile pictures. The mark still fits when it is cut to a circle |

The headers and covers keep their left side empty, because the profile picture sits there.

## Alt text

> A dial showing a grade out of 100, beside the words "How good is your TLS?"

For `linkedin-post.png` and `portrait.png`:

> A dial showing an A+, with the words "From a D to an A+".

For `x-post.png`:

> The ssl-toolkit app, listing every TLS version and cipher that example.com accepts.

## Draw them again

The script is in the [website's repository](https://github.com/russmckendrick/ssl-toolkit-website), because it uses the same dial and styles. With `pnpm dev` running there:

```bash
node scripts/media.mjs ../ssl-toolkit/assets/media
```

Add names, such as `square story`, to draw only those.
