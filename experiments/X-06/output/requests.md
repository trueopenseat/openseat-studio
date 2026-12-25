| Type | Asked | Request | Status |
| --- | --- | --- | --- |
| terminal | product, upgrade | exact Host, exact Origin | 101 |
| terminal | product, upgrade | exact Host, foreign Origin | closed |
| terminal | product, upgrade | exact Host, sibling Origin | closed |
| terminal | product, upgrade | exact Host, Origin with http | 101 |
| terminal | product, upgrade | exact Host, Origin null | closed |
| terminal | product, upgrade | exact Host, no Origin | closed |
| terminal | product, upgrade | foreign Host, same foreign Origin | 101 |
| terminal | product, upgrade | foreign Host, exact Origin | closed |
| terminal | product, upgrade | Host localhost, exact Origin | closed |
| terminal | product, upgrade | Host without its port, exact Origin | closed |
| terminal | product, upgrade | exact Host, foreign Origin, X-Forwarded-Host foreign | closed |
| terminal | product, upgrade | exact Host, foreign Origin, Forwarded foreign | closed |
| terminal | product, upgrade | exact Host, foreign Origin, X_Forwarded_Host foreign | closed |
| terminal | product, upgrade | exact, with Sec-WebSocket-Extensions | 101, chosen: permessage-deflate |
| terminal | product, upgrade | exact, with Sec_WebSocket_Extensions | 101, chosen: none |
| terminal | product, upgrade | exact, without the subprotocol | 101 |
| terminal | product, GET | exact Host | 200 |
| terminal | product, GET | foreign Host | 200 |
| terminal | proxy, upgrade | exact Host, Origin and cookie | 101 |
| terminal | proxy, upgrade | foreign Origin | 403 |
| terminal | proxy, upgrade | sibling Origin | 403 |
| terminal | proxy, upgrade | Origin with http | 403 |
| terminal | proxy, upgrade | two Origins | 403 |
| terminal | proxy, upgrade | no Origin | 403 |
| terminal | proxy, upgrade | foreign Host | 400 |
| terminal | proxy, upgrade | no cookie | 403 |
| terminal | proxy, upgrade | exact, with X-Forwarded-Host foreign | 101 |
| terminal | proxy, upgrade | exact, with Sec-Fetch-Site same-site | 403 |
| terminal | proxy, GET | a link from another site | 200 |
| terminal | proxy, GET | a frame of a sibling | 403 |
| code-server | product, upgrade | exact Host, exact Origin | 101 |
| code-server | product, upgrade | exact Host, foreign Origin | 403 |
| code-server | product, upgrade | exact Host, sibling Origin | 403 |
| code-server | product, upgrade | exact Host, Origin with http | 101 |
| code-server | product, upgrade | exact Host, Origin null | 403 |
| code-server | product, upgrade | exact Host, no Origin | 101 |
| code-server | product, upgrade | foreign Host, same foreign Origin | 101 |
| code-server | product, upgrade | foreign Host, exact Origin | 403 |
| code-server | product, upgrade | Host localhost, exact Origin | 403 |
| code-server | product, upgrade | Host without its port, exact Origin | 403 |
| code-server | product, upgrade | exact Host, foreign Origin, X-Forwarded-Host foreign | 101 |
| code-server | product, upgrade | exact Host, foreign Origin, Forwarded foreign | 101 |
| code-server | product, upgrade | exact Host, foreign Origin, X_Forwarded_Host foreign | 403 |
| code-server | product, upgrade | exact, with Sec-WebSocket-Extensions | 101, chosen: permessage-deflate |
| code-server | product, upgrade | exact, with Sec_WebSocket_Extensions | 101, chosen: none |
| code-server | product, GET | exact Host | 302 |
| code-server | product, GET | foreign Host | 302 |
| code-server | proxy, upgrade | exact Host, Origin and cookie | 101 |
| code-server | proxy, upgrade | foreign Origin | 403 |
| code-server | proxy, upgrade | sibling Origin | 403 |
| code-server | proxy, upgrade | Origin with http | 403 |
| code-server | proxy, upgrade | two Origins | 403 |
| code-server | proxy, upgrade | no Origin | 403 |
| code-server | proxy, upgrade | foreign Host | 400 |
| code-server | proxy, upgrade | no cookie | 403 |
| code-server | proxy, upgrade | exact, with X-Forwarded-Host foreign | 101 |
| code-server | proxy, upgrade | exact, with Sec-Fetch-Site same-site | 403 |
| code-server | proxy, GET | a link from another site | 302 |
| code-server | proxy, GET | a frame of a sibling | 403 |
| jupyterlab | product, upgrade | exact Host, exact Origin | 101 |
| jupyterlab | product, upgrade | exact Host, foreign Origin | 101 |
| jupyterlab | product, upgrade | exact Host, sibling Origin | 101 |
| jupyterlab | product, upgrade | exact Host, Origin with http | 101 |
| jupyterlab | product, upgrade | exact Host, Origin null | 101 |
| jupyterlab | product, upgrade | exact Host, no Origin | 101 |
| jupyterlab | product, upgrade | foreign Host, same foreign Origin | 403 |
| jupyterlab | product, upgrade | foreign Host, exact Origin | 403 |
| jupyterlab | product, upgrade | Host localhost, exact Origin | 403 |
| jupyterlab | product, upgrade | Host without its port, exact Origin | 101 |
| jupyterlab | product, upgrade | exact Host, foreign Origin, X-Forwarded-Host foreign | 101 |
| jupyterlab | product, upgrade | exact Host, foreign Origin, Forwarded foreign | 101 |
| jupyterlab | product, upgrade | exact Host, foreign Origin, X_Forwarded_Host foreign | 101 |
| jupyterlab | product, upgrade | exact, with Sec-WebSocket-Extensions | 101, chosen: none |
| jupyterlab | product, upgrade | exact, with Sec_WebSocket_Extensions | 101, chosen: none |
| jupyterlab | product, upgrade | exact Host and Origin, no token | 403 |
| jupyterlab | product, POST | token, no _xsrf, foreign Origin | 200 |
| jupyterlab | product, POST | no token | 403 |
| jupyterlab | product, GET | exact Host | 200 |
| jupyterlab | product, GET | foreign Host | 403 |
| jupyterlab | proxy, upgrade | exact Host, Origin and cookie | 101 |
| jupyterlab | proxy, upgrade | foreign Origin | 403 |
| jupyterlab | proxy, upgrade | sibling Origin | 403 |
| jupyterlab | proxy, upgrade | Origin with http | 403 |
| jupyterlab | proxy, upgrade | two Origins | 403 |
| jupyterlab | proxy, upgrade | no Origin | 403 |
| jupyterlab | proxy, upgrade | foreign Host | 400 |
| jupyterlab | proxy, upgrade | no cookie | 403 |
| jupyterlab | proxy, upgrade | exact, with X-Forwarded-Host foreign | 101 |
| jupyterlab | proxy, upgrade | exact, with Sec-Fetch-Site same-site | 403 |
| jupyterlab | proxy, GET | a link from another site | 200 |
| jupyterlab | proxy, GET | a frame of a sibling | 403 |
