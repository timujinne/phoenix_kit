defmodule PhoenixKit.Integrations.ZaiCodingProviderTest do
  @moduledoc """
  The built-in `zai_coding` provider: Z.ai's GLM Coding Plan endpoint, a
  subscription with its own keys, declared next to the pay-as-you-go `zai`
  provider. What the registry declares, and the key check against
  `GET /api/coding/paas/v4/models` with `Authorization: Bearer <key>` — the
  plain generic check, no `extra_headers`.

  The key check is routed through `Req.Test` (`:integrations_check_req_options`);
  nothing here opens a socket.
  """
  use ExUnit.Case, async: false

  alias PhoenixKit.Integrations
  alias PhoenixKit.Integrations.Encryption
  alias PhoenixKit.Integrations.Providers

  @stub __MODULE__.Stub

  # Headers `Req` adds on its own; everything else on the wire is ours.
  @req_default_headers ~w(accept-encoding user-agent host content-length)

  setup do
    previous = Application.fetch_env(:phoenix_kit, :integrations_check_req_options)

    Application.put_env(:phoenix_kit, :integrations_check_req_options,
      plug: {Req.Test, @stub},
      retry: false
    )

    on_exit(fn ->
      case previous do
        {:ok, value} -> Application.put_env(:phoenix_kit, :integrations_check_req_options, value)
        :error -> Application.delete_env(:phoenix_kit, :integrations_check_req_options)
      end
    end)

    :ok
  end

  describe "registry" do
    test "is a built-in API-key provider usable site-wide and personally, like zai" do
      p = Providers.get("zai_coding")
      zai = Providers.get("zai")

      assert p.name == "Z.ai GLM Coding Plan"
      assert p.icon == zai.icon
      assert p.auth_type == :api_key
      assert p.oauth_config == nil
      assert p.capabilities == [:ai_completions]
      assert p.capabilities == zai.capabilities
      assert Providers.scopes_of(p) == [:system, :personal]
      assert Providers.scopes_of(p) == Providers.scopes_of(zai)

      assert p in Providers.for_scope(:system)
      assert p in Providers.for_scope(:personal)
      assert p in Providers.with_capability(:ai_completions)
    end

    test "is listed right after zai" do
      keys = Enum.map(Providers.all(), & &1.key)

      assert Enum.drop_while(keys, &(&1 != "zai")) |> Enum.take(2) == ["zai", "zai_coding"]
    end

    test "is not pre-offered to users: an admin opts it in" do
      refute Map.get(Providers.get("zai_coding"), :personal_default)
    end

    test "the description names the plan and the GLM models" do
      description = Providers.get("zai_coding").description

      assert description =~ "GLM Coding Plan"
      assert description =~ "GLM"
    end

    test "base_url is the Coding Plan's OpenAI-compatible endpoint, without a trailing slash" do
      # AI consumers build `base_url <> "/chat/completions"`.
      assert Providers.base_url("zai_coding") == "https://api.z.ai/api/coding/paas/v4"
      assert Providers.base_url("zai_coding:work") == "https://api.z.ai/api/coding/paas/v4"
    end

    test "the general zai provider keeps its own endpoint" do
      assert Providers.base_url("zai") == "https://api.z.ai/api/paas/v4"
    end

    test "asks for the same one required, masked api_key as zai" do
      assert [field] = Providers.get("zai_coding").setup_fields
      assert [zai_field] = Providers.get("zai").setup_fields

      assert %{key: "api_key", type: :password, required: true} = field

      assert Map.take(field, [:key, :label, :type, :required, :placeholder, :options]) ==
               Map.take(zai_field, [:key, :label, :type, :required, :placeholder, :options])

      assert field.help =~ "z.ai/manage-apikey/apikey-list"
      assert field.help =~ "Coding Plan"
      assert "api_key" in Encryption.sensitive_fields()
    end

    test "instructions lead from the subscription to a pasted Coding Plan key, the same on both surfaces" do
      p = Providers.get("zai_coding")
      sections = Providers.instructions_for(p, :system)
      text = sections |> Enum.flat_map(& &1.steps) |> Enum.map_join("\n", &elem(&1, 0))
      notes = Enum.map_join(sections, "\n", &Map.get(&1, :note, ""))

      assert text =~ "https://z.ai/subscribe"
      assert text =~ "https://z.ai/manage-apikey/apikey-list"
      assert text =~ "**Personal Coding Plan**"
      assert text =~ "https://z.ai/manage-apikey/coding-plan/team/my-plan"
      assert text =~ "paste it into the form above"
      assert text =~ "quota"
      refute text =~ "https://z.ai/manage-apikey/billing"

      # The plan may answer with another GLM model than the one asked for.
      assert text <> notes =~ "different GLM model"

      assert Providers.instructions_for(p, :personal) == sections
    end

    test "declares the plain Bearer key check against the coding /models" do
      assert Providers.get("zai_coding").validation == %{
               url: "https://api.z.ai/api/coding/paas/v4/models",
               method: :get,
               auth_header: "Authorization",
               auth_prefix: "Bearer "
             }
    end
  end

  describe "key check" do
    test "GETs /api/coding/paas/v4/models with the key as a Bearer token, and nothing more" do
      test_pid = self()

      Req.Test.stub(@stub, fn conn ->
        send(test_pid, {:request, conn.method, conn.host, conn.request_path, conn.req_headers})
        Req.Test.json(conn, %{"object" => "list", "data" => []})
      end)

      assert :ok = check("0123abcd.efgh4567")

      assert_received {:request, "GET", "api.z.ai", "/api/coding/paas/v4/models", headers}

      assert [{"authorization", "Bearer 0123abcd.efgh4567"}] ==
               Enum.reject(headers, fn {name, _} -> name in @req_default_headers end)
    end

    test "a rejected key is reported as invalid credentials" do
      Req.Test.stub(@stub, fn conn ->
        conn
        |> Plug.Conn.put_status(401)
        |> Req.Test.json(%{"error" => %{"code" => "1000", "message" => "Authentication Failed"}})
      end)

      assert {:error, "Invalid credentials"} = check("bad.key")
    end

    test "a blank key never leaves the machine" do
      Req.Test.stub(@stub, fn _conn -> flunk("a blank key must not be sent") end)

      assert {:error, "No credentials configured"} = check("")
    end
  end

  defp check(key),
    do: Integrations.__do_validate__(Providers.get("zai_coding"), %{"api_key" => key})
end
