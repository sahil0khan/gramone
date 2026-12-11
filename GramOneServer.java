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

private static String registerPage(String next) {
    return registerPage(next, "");
}

private static String registerPage(String next, String error) {
    String content = """
<header class="page-heading"><span class="eyebrow">ACCOUNT ACCESS</span><h1>Create account</h1><p>Register to use GramOne services.</p></header>
<form class="form-card login-card" method="post" action="/register">
  <input type="hidden" name="next" value="__NEXT__">
  <div class="field"><label for="fullName">Full name</label><input id="fullName" name="fullName" required maxlength="100" autocomplete="name" placeholder="Your full name"></div>
  <div class="field"><label for="username">Username</label><input id="username" name="username" required minlength="3" maxlength="32" pattern="[A-Za-z0-9._-]{3,32}" autocomplete="username" placeholder="Choose a username"></div>
  <div class="field"><label for="email">Email address</label><input id="email" name="email" type="email" required maxlength="254" autocomplete="email" placeholder="you@example.com"></div>
  <div class="field"><label for="password">Password</label><input id="password" name="password" type="password" required minlength="10" maxlength="128" autocomplete="new-password" placeholder="At least 10 characters"></div>
  <div class="field"><label for="passwordConfirm">Confirm password</label><input id="passwordConfirm" name="passwordConfirm" type="password" required minlength="10" maxlength="128" autocomplete="new-password" placeholder="Enter the password again"></div>
  <p class="login-error" role="alert">__ERROR__</p>
  <div class="form-actions"><button class="btn btn-primary" type="submit">Create account</button></div>
  <p class="account-prompt">Already registered? <a href="/login?next=__NEXT__">Sign in</a></p>
</form>
""".replace("__NEXT__", htmlEscape(next)).replace("__ERROR__", htmlEscape(error));
    return pageHtml("Create account", content, "", false);
}
