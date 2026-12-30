package geoblock

import (
	"sort"
	"strings"
)

// Country represents an ISO-3166-1 alpha-2 country entry for Geo-IP blocking.
type Country struct {
	Code string `json:"code"`
	Name string `json:"name"`
}

var countryNames = map[string]string{
	"AF": "Afganistán",
	"AL": "Albania",
	"DZ": "Argelia",
	"AR": "Argentina",
	"AM": "Armenia",
	"AU": "Australia",
	"AZ": "Azerbaiyán",
	"BY": "Bielorrusia",
	"BR": "Brasil",
	"BG": "Bulgaria",
	"CA": "Canadá",
	"CL": "Chile",
	"CN": "China",
	"CO": "Colombia",
	"CU": "Cuba",
	"CZ": "Chequia",
	"DE": "Alemania",
	"EG": "Egipto",
	"ES": "España",
	"FR": "Francia",
	"GB": "Reino Unido",
	"GE": "Georgia",
	"HK": "Hong Kong",
	"HU": "Hungría",
	"ID": "Indonesia",
	"IN": "India",
	"IQ": "Irak",
	"IR": "Irán",
	"IL": "Israel",
	"IT": "Italia",
	"JP": "Japón",
	"KZ": "Kazajistán",
	"KP": "Corea del Norte",
	"KR": "Corea del Sur",
	"LT": "Lituania",
	"LV": "Letonia",
	"MD": "Moldavia",
	"MX": "México",
	"NG": "Nigeria",
	"NL": "Países Bajos",
	"PK": "Pakistán",
	"PL": "Polonia",
	"PT": "Portugal",
	"RO": "Rumanía",
	"RS": "Serbia",
	"RU": "Rusia",
	"SA": "Arabia Saudí",
	"SG": "Singapur",
	"SY": "Siria",
	"TH": "Tailandia",
	"TR": "Turquía",
	"TW": "Taiwán",
	"UA": "Ucrania",
	"US": "Estados Unidos",
	"VE": "Venezuela",
	"VN": "Vietnam",
	"ZA": "Sudáfrica",
}

// NormalizeCountryCode validates and uppercases a 2-letter ISO country code.
func NormalizeCountryCode(raw string) (string, bool) {
	cc := strings.ToUpper(strings.TrimSpace(raw))
	if len(cc) != 2 {
		return "", false
	}
	if cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		return "", false
	}
	return cc, true
}

// CountryName returns the Spanish display name or the code itself if unknown.
func CountryName(code string) string {
	if name, ok := countryNames[strings.ToUpper(strings.TrimSpace(code))]; ok {
		return name
	}
	return strings.ToUpper(strings.TrimSpace(code))
}

// ListCountries returns the sorted catalog of selectable countries.
func ListCountries() []Country {
	out := make([]Country, 0, len(countryNames))
	for code, name := range countryNames {
		out = append(out, Country{Code: code, Name: name})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}
