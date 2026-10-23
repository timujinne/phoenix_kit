defmodule PhoenixKit.Integrations.ZaiProviderTranslationsTest do
  @moduledoc """
  Every string of the two Z.ai provider definitions (`zai`, `zai_coding`) is
  in the template (`.pot`) and translated, not fuzzy, in each of the eight
  shipped locales, with the markdown links and bold runs of the source intact
  and the brand names (Z.ai, GLM) left as they are. Nothing checks the
  catalogues on its own and a missing entry only shows as English in the
  browser, so this reads the `gettext/1` calls of `zai/0` and `zai_coding/0`
  in `providers.ex` and looks each msgid up. `en` is the source language and
  keeps empty msgstr values.
  """
  use ExUnit.Case, async: true

  @locales ~w(de es et fr it pl ru uk)
  @root Path.expand("../../..", __DIR__)
  @source "lib/phoenix_kit/integrations/providers.ex"

  # Each provider and the definition that follows it in `providers.ex`.
  @providers [{"zai", "zai_coding"}, {"zai_coding", "elevenlabs"}]

  # The literal `gettext("...")` msgids between `defp <provider> do` and the
  # next provider.
  defp provider_msgids({provider, next}) do
    code = File.read!(Path.join(@root, @source))
    [_, rest] = String.split(code, "defp #{provider} do", parts: 2)
    [definition, _] = String.split(rest, "defp #{next} do", parts: 2)

    ~r/(?<![a-z_])gettext\(\s*"((?:[^"\\]|\\.)*)"/s
    |> Regex.scan(definition)
    |> Enum.map(fn [_, msgid] -> msgid end)
    |> Enum.uniq()
  end

  defp catalogue(path) do
    {:ok, po} = Expo.PO.parse_file(Path.join(@root, path))

    for %Expo.Message.Singular{} = message <- po.messages, into: %{} do
      {IO.iodata_to_binary(message.msgid), message}
    end
  end

  # What a translator must leave alone: the target of each markdown link and
  # the `**` marks. A slip in either ships a dead link or a bold run that
  # never closes. The link text stays too: it names a page of Z.ai's console,
  # which is in English, so every locale shows it as the console does.
  defp markup_problems(msgid, msgstr) do
    [
      {link_targets(msgstr) != link_targets(msgid), "link targets differ"},
      {link_texts(msgstr) != link_texts(msgid), "link texts differ"},
      {bold_marks(msgstr) != bold_marks(msgid), "`**` marks differ"}
    ]
    |> Enum.filter(fn {differs?, _problem} -> differs? end)
    |> Enum.map(fn {_differs?, problem} -> problem end)
  end

  defp link_targets(text) do
    ~r/\]\(([^)]*)\)/
    |> Regex.scan(text)
    |> Enum.map(fn [_, target] -> target end)
  end

  defp link_texts(text) do
    ~r/\[([^\]]*)\]\(/
    |> Regex.scan(text)
    |> Enum.map(fn [_, label] -> label end)
  end

  defp bold_marks(text), do: length(String.split(text, "**")) - 1

  @brands ["Z.ai", "GLM"]

  # Brand names a translator must leave as they are.
  defp brand_problems(msgid, msgstr) do
    for brand <- @brands, String.contains?(msgid, brand), not String.contains?(msgstr, brand) do
      "#{brand} is translated away"
    end
  end

  defp provider_msgids, do: @providers |> Enum.flat_map(&provider_msgids/1) |> Enum.uniq()

  test "the zai provider's strings are exactly these" do
    assert provider_msgids({"zai", "zai_coding"}) == [
             "Z.ai",
             "AI model access via Z.ai (GLM models)",
             "API Key",
             "From z.ai/manage-apikey/apikey-list",
             "Create a Z.ai account",
             "Go to [z.ai/model-api](https://z.ai/model-api) and sign up or log in",
             "Add credits",
             "Go to [Billing](https://z.ai/manage-apikey/billing) and top up your balance",
             "The API bills the account balance — without credit Z.ai refuses requests with code 1113 (insufficient balance)",
             "An existing key of an account that has had a GLM Coding Plan (a Compatible key, created before 16 October 2026) is billed on this API from the account balance or usage bundles, not from the plan quota.",
             "Create an API key",
             "Go to [API Keys](https://z.ai/manage-apikey/apikey-list) and create a key under **Standard API Key**",
             "Copy the key and paste it into the form above"
           ]
  end

  test "the zai_coding provider's strings are exactly these" do
    assert provider_msgids({"zai_coding", "elevenlabs"}) == [
             "Z.ai GLM Coding Plan",
             "AI model access via a Z.ai GLM Coding Plan subscription",
             "API Key",
             "From z.ai/manage-apikey/apikey-list, under Personal Coding Plan",
             "Subscribe to the GLM Coding Plan",
             "Go to [z.ai/model-api](https://z.ai/model-api) and sign up or log in",
             "Choose a plan on [GLM Coding Plan](https://z.ai/subscribe) and subscribe",
             "Create an API key",
             "Go to [API Keys](https://z.ai/manage-apikey/apikey-list) and create a key under **Personal Coding Plan**",
             "A Team Plan member gets the key from [Team Coding Plan → My Plan](https://z.ai/manage-apikey/coding-plan/team/my-plan)",
             "Copy the key and paste it into the form above",
             "A Standard API Key does not use the plan: on this endpoint it is billed from the account balance. Use a Coding Plan key here.",
             "How the plan is used",
             "Calls use the plan's quota (a 5-hour and a weekly limit), not per-token billing; when the quota runs out, calls fail until it resets",
             "The plan may answer with a different GLM model than the one asked for: Z.ai routes requests for older models to the plan's current ones"
           ]
  end

  test "the template (.pot) has every msgid" do
    template = catalogue("priv/gettext/default.pot")

    for msgid <- provider_msgids() do
      assert Map.has_key?(template, msgid), "default.pot is missing #{inspect(msgid)}"
    end
  end

  test "the markup check notices a damaged translation" do
    source = "Go to [Billing](https://z.ai/manage-apikey/billing) and **pay**"

    assert [] ==
             markup_problems(
               source,
               "Gehe zu [Billing](https://z.ai/manage-apikey/billing) und **zahle**"
             )

    assert ["link targets differ"] ==
             markup_problems(
               source,
               "Gehe zu [Billing](https://z.ai/manage-apikey/apikey-list) und **zahle**"
             )

    assert ["link targets differ", "link texts differ"] ==
             markup_problems(source, "Gehe zu Billing und **zahle**")

    assert ["link texts differ"] ==
             markup_problems(
               source,
               "Gehe zu [Abrechnung](https://z.ai/manage-apikey/billing) und **zahle**"
             )

    assert ["`**` marks differ"] ==
             markup_problems(
               source,
               "Gehe zu [Billing](https://z.ai/manage-apikey/billing) und **zahle"
             )
  end

  test "the brand check notices a translated brand" do
    source = "AI model access via Z.ai (GLM models)"

    assert [] == brand_problems(source, "KI-Modellzugriff über Z.ai (GLM-Modelle)")
    assert ["Z.ai is translated away"] == brand_problems(source, "Zugriff über Z (GLM)")
  end

  for locale <- @locales do
    test "#{locale} translates every msgid, none left fuzzy" do
      catalogue = catalogue("priv/gettext/#{unquote(locale)}/LC_MESSAGES/default.po")

      for msgid <- provider_msgids() do
        message = Map.get(catalogue, msgid)

        assert message, "#{unquote(locale)} is missing #{inspect(msgid)}"

        assert IO.iodata_to_binary(message.msgstr) != "",
               "#{unquote(locale)} leaves #{inspect(msgid)} untranslated"

        refute "fuzzy" in List.flatten(message.flags),
               "#{unquote(locale)} marks #{inspect(msgid)} fuzzy"
      end
    end

    test "#{locale} keeps the links, bold runs and brand names of every msgid" do
      catalogue = catalogue("priv/gettext/#{unquote(locale)}/LC_MESSAGES/default.po")

      for msgid <- provider_msgids(), message = Map.get(catalogue, msgid) do
        msgstr = IO.iodata_to_binary(message.msgstr)

        assert [] == markup_problems(msgid, msgstr),
               "#{unquote(locale)} breaks the markup of #{inspect(msgid)}"

        assert [] == brand_problems(msgid, msgstr),
               "#{unquote(locale)} breaks a brand name in #{inspect(msgid)}"
      end
    end
  end
end
