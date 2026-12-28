variable "aws_region" {
  description = "Region Security Hub runs in. Standards subscription ARNs are regional, so this is used to build them."
  type        = string
}

variable "enable_finding_aggregator" {
  description = "Create a finding aggregator that pulls findings from all regions into this one. Leave false for a single-region deployment - an aggregator with nothing to aggregate only adds noise. Set true when you enable Security Hub in other regions and want this region to be the aggregation (home) region."
  type        = bool
  default     = false
}

variable "auto_enable_standards" {
  description = "Automatically enable the subscribed standards in Security Hub."
  type        = bool
  default     = true
}
