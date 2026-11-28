# Copyright (c) 2015, Frappe Technologies Pvt. Ltd. and Contributors
# License: MIT. See LICENSE

from frappe.utils import today, getdate, date_diff
from urllib.parse import urljoin, urlparse

import frappe
from nozom_login.subscription import get_subscription_status
import frappe.utils
from frappe import _
from frappe.apps import get_default_path
from frappe.auth import LoginManager
from frappe.core.doctype.navbar_settings.navbar_settings import get_app_logo
from frappe.rate_limiter import rate_limit
from frappe.utils import cint, get_url
from frappe.utils.data import escape_html
from frappe.utils.html_utils import get_icon_html
from frappe.utils.jinja import guess_is_path
from frappe.utils.oauth import get_oauth2_authorize_url, get_oauth_keys, redirect_post_login
from frappe.utils.password import get_decrypted_password
from frappe.website.utils import get_home_page

no_cache = True


def get_context(context):
	from frappe.integrations.frappe_providers.frappecloud_billing import get_site_login_url
	from frappe.utils.frappecloud import on_frappecloud

	redirect_to = frappe.local.request.args.get("redirect-to")
	redirect_to = sanitize_redirect(redirect_to)

	if frappe.session.user != "Guest":
		if not redirect_to:
			if frappe.session.data.user_type == "Website User":
				redirect_to = get_default_path() or get_home_page()
			else:
				redirect_to = get_default_path() or "/desk"

		if redirect_to != "login":
			frappe.local.flags.redirect_location = redirect_to
			raise frappe.Redirect

	context.no_header = True
	context.for_test = "login.html"
	context["title"] = "Login"
	context["hide_login"] = True  # dont show login link on login page again.
	context["provider_logins"] = []
	context["disable_signup"] = cint(frappe.get_website_settings("disable_signup"))
	context["show_footer_on_login"] = cint(frappe.get_website_settings("show_footer_on_login"))
	context["disable_user_pass_login"] = cint(frappe.get_system_settings("disable_user_pass_login"))
	context["logo"] = get_app_logo()
	context["app_name"] = (
		frappe.get_website_settings("app_name") or frappe.get_system_settings("app_name") or _("Frappe")
	)

	signup_form_template = frappe.get_hooks("signup_form_template")
	if signup_form_template and len(signup_form_template):
		path = signup_form_template[-1]
		if not guess_is_path(path):
			path = frappe.get_attr(signup_form_template[-1])()
	else:
		path = "frappe/templates/signup.html"

	if path:
		context["signup_form_template"] = frappe.get_template(path).render()

	providers = frappe.get_all(
		"Social Login Key",
		filters={"enable_social_login": 1},
		fields=["name", "client_id", "base_url", "provider_name", "icon"],
		order_by="name",
	)

	for provider in providers:
		client_secret = get_decrypted_password(
			"Social Login Key", provider.name, "client_secret", raise_exception=False
		)
		if not client_secret:
			continue

		icon = None
		if provider.icon:
			if provider.provider_name == "Custom":
				icon = get_icon_html(provider.icon, small=True)
			else:
				icon = f"<img src={escape_html(provider.icon)!r} alt={escape_html(provider.provider_name)!r}>"

		if provider.client_id and provider.base_url and get_oauth_keys(provider.name):
			context.provider_logins.append(
				{
					"name": provider.name,
					"provider_name": provider.provider_name,
					"auth_url": get_oauth2_authorize_url(provider.name, redirect_to),
					"icon": icon,
				}
			)
			context["social_login"] = True

	if cint(frappe.db.get_value("LDAP Settings", "LDAP Settings", "enabled")):
		from frappe.integrations.doctype.ldap_settings.ldap_settings import LDAPSettings

		context["ldap_settings"] = LDAPSettings.get_ldap_client_settings()

	login_label = [_("Email")]

	if frappe.utils.cint(frappe.get_system_settings("allow_login_using_mobile_number")):
		login_label.append(_("Mobile"))

	if frappe.utils.cint(frappe.get_system_settings("allow_login_using_user_name")):
		login_label.append(_("Username"))

	context["login_label"] = f" {_('or')} ".join(login_label)

	context["login_with_email_link"] = frappe.get_system_settings("login_with_email_link")
	context["login_with_frappe_cloud_url"] = (
		f"{get_site_login_url()}?site={frappe.local.site}"
		if on_frappecloud() and frappe.conf.get("fc_communication_secret")
		else None
	)

	# Subscription provider:
	# - legacy_file keeps current Milenyum clients unchanged.
	# - nozom reads subscription state from NOZOM Cloud.
	subscription_status = get_subscription_status()

	context["subscription_provider"] = (
		subscription_status.get("provider")
	)

	context["subscription_status"] = (
		subscription_status.get("status")
	)

	context["expiry_date"] = (
		subscription_status.get("expiry_date")
	)

	remaining_days = subscription_status.get("remaining_days")
	context["remaining_days"] = remaining_days

	context["subscription_blocked"] = bool(
		subscription_status.get("blocked")
	)

	# Presentation only: countdown is shown during the final 5 days.
	# Uses the existing remaining_days value from get_subscription_status().
	show_remaining_days = False
	remaining_days_label = None

	if (
		remaining_days is not None
		and not context["subscription_blocked"]
	):
		try:
			days_left = int(remaining_days)
		except (TypeError, ValueError):
			days_left = None

		if days_left is not None and 0 <= days_left <= 5:
			show_remaining_days = True
			if days_left == 1:
				remaining_days_label = _("1 day remaining")
			else:
				remaining_days_label = _("{0} days remaining").format(
					days_left
				)

	context["show_remaining_days"] = show_remaining_days
	context["remaining_days_label"] = remaining_days_label

	context["subscription_source_available"] = (
		subscription_status.get(
			"source_available",
			True,
		)
	)

	# Canonical login locale for messaging and language switcher.
	# Prefer the site/page language already selected for this request.
	lang = str(
		frappe.local.lang or "en"
	).lower()

	login_locale = (
		"ar"
		if lang.startswith("ar")
		else "en"
	)

	context["login_locale"] = login_locale

	# Prefer Arabic provider copy when the login page is Arabic.
	subscription_message = subscription_status.get("message")
	subscription_message_ar = subscription_status.get("message_ar")

	if (
		login_locale == "ar"
		and subscription_message_ar
	):
		context["subscription_message"] = (
			subscription_message_ar
		)
	else:
		context["subscription_message"] = (
			subscription_message
		)

	# Company name is displayed as text only.
	# NOZOM identity and logo remain fixed.
	default_company = frappe.defaults.get_global_default(
		"company"
	)

	company_name = None

	if default_company:
		company_name = frappe.db.get_value(
			"Company",
			default_company,
			"company_name",
		)

	if not company_name:
		company_name = frappe.db.get_value(
			"Company",
			{},
			"company_name",
			order_by="creation asc",
		)

	context["company_name"] = (
		company_name
		or context.get("app_name")
		or _("Company System")
	)

	context["is_nozom_site"] = (
		subscription_status.get("provider")
		== "nozom"
	)

	context["nozom_logo"] = (
		"/assets/nozom_login/images/nozom-logo.png"
	)

	context["nozom_website"] = (
		"https://www.nozom.cloud"
	)

	context["nozom_whatsapp"] = (
		"https://wa.me/971505005217"
	)


	# Dynamic company identity
	default_company = frappe.defaults.get_global_default(
		"company"
	)

	company = None

	if default_company:
		company = frappe.db.get_value(
			"Company",
			default_company,
			[
				"name",
				"company_name",
				"company_logo",
				"country",
				"default_currency",
			],
			as_dict=True,
		)

	if not company:
		companies = frappe.get_all(
			"Company",
			fields=[
				"name",
				"company_name",
				"company_logo",
				"country",
				"default_currency",
			],
			order_by="creation asc",
			limit=1,
		)

		company = companies[0] if companies else None

	context["company_name"] = (
		company.get("company_name")
		if company
		else context.get("app_name")
	)

	context["company_logo"] = (
		company.get("company_logo")
		if company
		else None
	)

	context["company_country"] = (
		company.get("country")
		if company
		else None
	)

	context["company_currency"] = (
		company.get("default_currency")
		if company
		else None
	)

	context["is_nozom_site"] = (
		subscription_status.get("provider")
		== "nozom"
	)

	context["login_brand_name"] = (
		"NOZOM Cloud"
		if context["is_nozom_site"]
		else (
			frappe.get_website_settings(
				"app_name"
			)
			or "Milenyum"
		)
	)

	context["login_logo"] = (
		context["company_logo"]
		or "/assets/nozom_login/images/app_logo.png"
	)

	return context
#------------------

@frappe.whitelist(allow_guest=True)
def login_via_token(login_token: str):
	sid = frappe.cache.get_value(f"login_token:{login_token}", expires=True)
	if not sid:
		frappe.respond_as_web_page(_("Invalid Request"), _("Invalid Login Token"), http_status_code=417)
		return

	frappe.local.form_dict.sid = sid
	frappe.local.login_manager = LoginManager()

	redirect_post_login(
		desk_user=frappe.db.get_value("User", frappe.session.user, "user_type") == "System User"
	)


def get_login_with_email_link_ratelimit() -> int:
	return frappe.get_system_settings("rate_limit_email_link_login") or 5


@frappe.whitelist(allow_guest=True, methods=["POST"])
@rate_limit(limit=get_login_with_email_link_ratelimit, seconds=60 * 60)
def send_login_link(email: str):
	if not frappe.get_system_settings("login_with_email_link"):
		return

	expiry = frappe.get_system_settings("login_with_email_link_expiry") or 10
	link = _generate_temporary_login_link(email, expiry)

	app_name = (
		frappe.get_website_settings("app_name") or frappe.get_system_settings("app_name") or _("Frappe")
	)

	subject = _("Login To {0}").format(app_name)

	frappe.sendmail(
		subject=subject,
		recipients=email,
		template="login_with_email_link",
		args={"link": link, "minutes": expiry, "app_name": app_name},
		now=True,
	)


def _generate_temporary_login_link(email: str, expiry: int):
	assert isinstance(email, str)

	if not frappe.db.exists("User", email):
		frappe.throw(_("User with email address {0} does not exist").format(email), frappe.DoesNotExistError)
	key = frappe.generate_hash()
	frappe.cache.set_value(f"one_time_login_key:{key}", email, expires_in_sec=expiry * 60)

	return get_url(f"/api/method/frappe.www.login.login_via_key?key={key}")


@frappe.whitelist(allow_guest=True, methods=["GET"])
@rate_limit(limit=get_login_with_email_link_ratelimit, seconds=60 * 60)
def login_via_key(key: str):
	cache_key = f"one_time_login_key:{key}"
	email = frappe.cache.get_value(cache_key)

	if email:
		frappe.cache.delete_value(cache_key)
		frappe.local.login_manager.login_as(email)

		redirect_post_login(
			desk_user=frappe.db.get_value("User", frappe.session.user, "user_type") == "System User"
		)
	else:
		frappe.respond_as_web_page(
			_("Not Permitted"),
			_("The link you trying to login is invalid or expired."),
			http_status_code=403,
			indicator_color="red",
		)


def sanitize_redirect(redirect: str | None) -> str | None:
	"""Only allow redirect on same domain.

	Allowed redirects:
	- Same host e.g. https://frappe.localhost/path
	- Just path e.g. /app gets converted to https://frappe.localhost/app
	"""
	if not redirect:
		return redirect

	parsed_redirect = urlparse(redirect)

	parsed_request_host = urlparse(frappe.local.request.url)
	output_parsed_url = parsed_redirect._replace(
		netloc=parsed_request_host.netloc, scheme=parsed_request_host.scheme
	)
	if parsed_redirect.netloc:
		if parsed_request_host.netloc != parsed_redirect.netloc:
			output_parsed_url = output_parsed_url._replace(path="/desk")
		else:
			output_parsed_url = output_parsed_url._replace(path=parsed_redirect.path)

	return output_parsed_url.geturl()
