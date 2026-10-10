"""Hosting-platform suffixes: domains under which a platform gives each customer (tenant) a name of its own, such as
<tenant>.github.io. The registrable (organisation) domain of a domain under one of them keeps the tenant label
(knowledge.registrable_domain), so that two tenants are two senders or organisations, not one.

Hand-compiled on 2026-10-10. Every entry except onmicrosoft.com is a plain (not wildcard) rule of the private section
of the Public Suffix List, as checked against the list on that date; the list itself is not included. onmicrosoft.com
(the default domain of each Microsoft 365 tenant) is not in that list and is added here. Incomplete: a platform
missing here folds its tenants into the platform's own domain.
"""

COMPILED = "2026-10-10"

PLATFORM_SUFFIXES = frozenset("""
    github.io githubusercontent.com gitlab.io bitbucket.io
    netlify.app vercel.app vercel.dev now.sh herokuapp.com onrender.com fly.dev deno.dev surge.sh repl.co
    web.app firebaseapp.com appspot.com cloudfunctions.net blogspot.com translate.goog
    pages.dev workers.dev r2.dev
    azurewebsites.net azurestaticapps.net cloudapp.net blob.core.windows.net web.core.windows.net trafficmanager.net
    azureedge.net azure-mobile.net onmicrosoft.com
    s3.amazonaws.com cloudfront.net amplifyapp.com elasticbeanstalk.com
    wixsite.com square.site notion.site webflow.io carrd.co framer.app myshopify.com readthedocs.io pythonanywhere.com
    ngrok.io ngrok-free.app ngrok.app duckdns.org ddns.net
    """.split())
# The most labels a platform suffix has (blob.core.windows.net).
MAX_LABELS = max(s.count(".") + 1 for s in PLATFORM_SUFFIXES)
