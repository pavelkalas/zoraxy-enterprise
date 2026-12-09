package statistic

import (
	"encoding/json"
	"net/http"

	"imuslab.com/zoraxy/mod/utils"
)

/*
	Handler.go

	This script handles incoming request for loading the statistic of the day

*/

func (c *Collector) HandleTodayStatLoad(w http.ResponseWriter, r *http.Request) {

	fast, _ := utils.GetBool(r, "fast")
	if fast {
		//Only return the counter
		c.summaryMu.Lock()
		exported := DailySummaryExport{
			TotalRequest: c.DailySummary.TotalRequest,
			ErrorRequest: c.DailySummary.ErrorRequest,
			ValidRequest: c.DailySummary.ValidRequest,
		}
		c.summaryMu.Unlock()
		js, _ := json.Marshal(exported)
		utils.SendJSONResponse(w, string(js))
	} else {
		//Return everything
		exported := c.GetExportSummary()
		js, _ := json.Marshal(exported)
		utils.SendJSONResponse(w, string(js))
	}

}
