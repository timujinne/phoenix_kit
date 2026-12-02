defmodule PhoenixKitWeb.PdfViewer do
  @moduledoc """
  The URL an inline PDF frame loads.

  A browser's own PDF viewer is not the same everywhere: Safari on an iPad
  or an iPhone draws a PDF inside an `<iframe>` as a still picture of its
  first page, with no way to reach the others. The PDF.js viewer that
  `phoenix_kit_catalogue` vendors (served at `/_pdfjs/`, see
  `PhoenixKitWeb.PdfViewerController`) draws every page itself, so a frame
  that loads it shows the whole document on every device.

  `frame_src/1` gives that viewer's URL for a PDF file URL when the viewer
  can be served, and the file URL itself (the browser's own viewer)
  otherwise. The file URL must be on the site's own origin: the viewer
  refuses to open a file from another one.

  ## Configuration

      config :phoenix_kit, :pdf_viewer, :auto

    * `:auto` (default) — PDF.js when the catalogue's vendored viewer is
      installed, the browser's own viewer otherwise.
    * `:pdfjs` — always PDF.js (a host that serves `/_pdfjs/` itself).
    * `:native` — always the browser's own viewer.
  """

  @viewer_path "/_pdfjs/web/viewer.html"

  @doc """
  The `src` for a frame that shows the PDF at `file_url`.

  `nil` stays `nil`.
  """
  @spec frame_src(String.t() | nil) :: String.t() | nil
  def frame_src(nil), do: nil

  def frame_src(file_url) when is_binary(file_url) do
    if pdfjs?(),
      do: @viewer_path <> "?file=" <> URI.encode_www_form(file_url),
      else: file_url
  end

  @doc """
  Whether inline PDFs are shown through PDF.js (see the moduledoc).
  """
  @spec pdfjs?() :: boolean()
  def pdfjs? do
    case Application.get_env(:phoenix_kit, :pdf_viewer, :auto) do
      :pdfjs -> true
      :native -> false
      _ -> PhoenixKitWeb.PdfViewerController.viewer_installed?()
    end
  end
end
