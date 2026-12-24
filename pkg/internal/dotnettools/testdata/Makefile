all: default.dll.b64 product.dll.b64

%.dll.b64: Program.cs %.csproj
	dotnet build --configuration Release --output bin/$* -p:BaseIntermediateOutputPath=bin/obj/$*/ $*.csproj
	base64 --wrap=96 bin/$*/Contoso.Orders.Api.dll > $@
