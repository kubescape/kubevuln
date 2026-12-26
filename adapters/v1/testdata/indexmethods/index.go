package indexmethods

type cveExceptionIndex struct{}

func (*cveExceptionIndex) lookup()      {}
func (*cveExceptionIndex) lookupMatch() {}

type otherIndex struct{}

func (otherIndex) lookup() {}

func scan(idx *cveExceptionIndex) {
	idx.lookupMatch()
	otherIndex{}.lookup()
}
