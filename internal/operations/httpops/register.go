// Package httpops supplies reusable HTTP and parameter operations.
package httpops

import (
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

func Register(reg contract.Registry) {
	reg["http.chain_token_bind"] = ChainTokenBind
	reg["http.get"] = Get
	reg["http.request"] = Request
	reg["http.form_encode"] = FormEncode
	reg["http.form_field_replace"] = FormFieldReplace
	reg["http.form_extract"] = FormExtract
	reg["http.form_action"] = FormAction
	reg["http.form_get_url"] = FormGetURL
	reg["http.form_refresh"] = FormRefresh
	reg["http.multipart_encode"] = MultipartEncode
	reg["http.parameter_replace"] = ParameterReplace
	reg["http.parameter_remove"] = ParameterRemove
}
