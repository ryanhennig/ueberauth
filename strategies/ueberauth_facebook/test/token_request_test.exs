defmodule Ueberauth.Strategy.Facebook.TokenRequestTest do
  use ExUnit.Case, async: false

  alias Ueberauth.Strategy.Facebook.OAuth

  setup do
    previous = Application.get_env(:oauth2, :adapter)
    Application.put_env(:oauth2, :adapter, Tesla.Mock)

    on_exit(fn ->
      if previous,
        do: Application.put_env(:oauth2, :adapter, previous),
        else: Application.delete_env(:oauth2, :adapter)
    end)

    test_pid = self()

    Tesla.Mock.mock(fn env ->
      send(test_pid, {:token_request, env})

      %Tesla.Env{
        env
        | status: 200,
          headers: [{"content-type", "application/json"}],
          body: ~s({"access_token":"tok","token_type":"bearer","expires_in":3600})
      }
    end)

    :ok
  end

  defp client(opts \\ []) do
    OAuth.client([client_id: "app_id", client_secret: "app_secret"] ++ opts)
  end

  test "defaults to a POST token request" do
    assert client().token_method == :post
  end

  test "sends the code and client secret in the POST body, not the URL" do
    client =
      OAuth.get_token!([code: "the_code"], client_id: "app_id", client_secret: "app_secret")

    assert client.token.access_token == "tok"

    assert_received {:token_request, env}
    assert env.method == :post

    refute env.url =~ "app_secret"
    refute env.url =~ "the_code"
    refute URI.parse(env.url).query

    body = body_params(env)
    assert body["client_secret"] == "app_secret"
    assert body["code"] == "the_code"
    assert body["client_id"] == "app_id"
    assert body["grant_type"] == "authorization_code"
  end

  test "token_method can still be overridden through options" do
    OAuth.get_token!([code: "the_code"],
      client_id: "app_id",
      client_secret: "app_secret",
      token_method: :get
    )

    assert_received {:token_request, env}
    assert env.method == :get
  end

  defp body_params(%Tesla.Env{body: body}) when is_binary(body), do: URI.decode_query(body)
  defp body_params(%Tesla.Env{body: body}) when is_map(body), do: body

  defp body_params(%Tesla.Env{body: body}) when is_list(body),
    do: Map.new(body, fn {k, v} -> {to_string(k), v} end)
end
