export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.hostname === "autoswitch.uriv.me") {
      url.hostname = "retype.uriv.me";
      return Response.redirect(url.toString(), 301);
    }
    return env.ASSETS.fetch(request);
  },
};
