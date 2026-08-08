/* Facebook SDK init — kept in an external file so the page's
   Content-Security-Policy (script-src 'self' connect.facebook.net,
   no 'unsafe-inline') is satisfied. */
window.fbAsyncInit = function () {
  FB.init({ xfbml: true, version: 'v19.0' });
};