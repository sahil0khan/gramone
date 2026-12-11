private static String loginPage(String next) {
    return loginPage(next, "");
}

private static String loginPage(String next, String error) {
    String content = """
<header class="page-heading"><span class="eyebrow">ACCOUNT ACCESS</span><h1>Sign in</h1><p>Sign in to use GramOne services.</p></header>
<form class="form-card login-card" method="post" action="/login">
  <input type="hidden" name="next" value="__NEXT__">
  <div class="field"><label for="identifier">Username or email</label><input id="identifier" name="identifier" required autocomplete="username" placeholder="Enter your username or email"></div>
  <div class="field"><label for="password">Password</label><input id="password" name="password" type="password" required autocomplete="current-password" placeholder="Enter your password"></div>
  <p class="login-error" role="alert">__ERROR__</p>
  <div class="form-actions"><button class="btn btn-primary" type="submit">Sign in</button></div>
  <p class="account-prompt">New to GramOne? <a href="/register?next=__NEXT__">Create an account</a></p>
</form>
""".replace("__NEXT__", htmlEscape(next)).replace("__ERROR__", htmlEscape(error));
    return pageHtml("Sign in", content, "", false);
}
